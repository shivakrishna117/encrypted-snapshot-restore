"""Restores the benchmark snapshot in each mode and records timings as CSV.

Modes: file (Firecracker's own File backend, reference), plain-eager, plain-lazy, plain-prefetch,
       enc-eager, enc-lazy, enc-prefetch (prefetch modes need a working set: run `record` first).
plain-prefetch is the unencrypted control for enc-prefetch (same mechanism, no crypto).

Per restore:
  load_ms         PUT /snapshot/load (resume_vm=true) round trip
  first_resp_ms   load start -> guest answers `ping` over vsock
  touch_ms        host-measured `touch` request (guest reads every working-set page)
  guest_touch_ms  the guest's own timing of that loop
  touch2_ms       a second `touch` (all pages present: steady state)
  total_ms        load start -> end of first touch
  gate_ms         reseed gate (entropy -> ACK -> secret), between first_resp and touch; ready_ms = load start -> gate done
  control_ms      restore requested -> load start: DEK unwrap, VM-state decrypt, handler start, Firecracker start
  e2e_ms          restore requested -> end of first touch. THE number to quote: total_ms starts at load and
                  so hides whatever a mode does before it (handler startup checks, buffers).
plus the handler's stats (faults, decrypt time, ...).

Usage:
  python3 restore.py record [--gate full]        # write ~/fc/ss/base/ws.txt from a plain-lazy restore
  python3 restore.py run [--modes ...] [--reps 10] [--threads 1] [--gate none|kernel|full] [--out results.csv]
                         [--dek-cache] [--cold] [--no-spin]
  python3 restore.py once --modes file           # single restore, full row printed
  python3 restore.py tamper                      # corrupted page must stop every encrypted mode
"""
import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fc
import gate as gatemod

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "keys"))
import envelope  # noqa: E402

ALL_MODES = ["file", "plain-eager", "plain-lazy", "plain-prefetch", "enc-eager", "enc-lazy", "enc-prefetch"]
RUN = fc.SS / "run"


_keks = {}


def kek_for(key_id):
    """KEK client for a manifest's kek_id, kept across restores (a long-lived control plane keeps its
    Key Vault token and connection warm the same way)."""
    backend = "local" if key_id.startswith("local:") else "azure"
    if backend not in _keks:
        _keks[backend] = envelope.get_kek(backend)
    return _keks[backend]


_dek_cache = {}


def unwrap(enc_dir, cache=False):
    """Control-plane step before an encrypted restore: verify the manifest signature, unwrap the DEK.
    Returns (dek, unwrap_ms, verified manifest), or (None, 0, None) for an unsealed offline snapshot
    that still has dek.bin.
    cache: keep unwrapped DEKs in this process's memory, keyed by the signed (snapshot id, wrapped DEK),
    so only the first restore of a snapshot pays the Key Vault round trip. The signature is still checked
    every time. Trade-off: plain DEKs live in control-plane memory (as they briefly do anyway)."""
    if not (enc_dir / "manifest.sig").exists():
        return None, 0.0, None
    t = time.perf_counter()
    if cache:
        m = envelope.verified_manifest(enc_dir)
        key = (m["snapshot_id"], m["wrapped_dek"])
        if key not in _dek_cache:
            _, _dek_cache[key] = envelope.open_dek(enc_dir, kek_for(m.get("kek_id", "")))
        dek = _dek_cache[key]
    else:
        m = json.loads((enc_dir / "manifest.json").read_text())  # only to pick the KEK backend; open_dek verifies
        m, dek = envelope.open_dek(enc_dir, kek_for(m.get("kek_id", "")))
    return dek, (time.perf_counter() - t) * 1e3, m


def drop_page_cache(paths):
    """Evicts files from the host page cache (no root needed), so the next restore reads them from disk."""
    for p in paths:
        if Path(p).exists():
            fd = os.open(p, os.O_RDONLY)
            try:
                os.fsync(fd)
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)


def restore_once(mode, threads=1, record=None, spin=False, cpus=None, enc_dir=None, expect_failure=False,
                 dek_from=None, fn_name="fn", gate="none", snap_dir=None, requests=(), work="touch",
                 ws_file=None, dek_cache=False, handler_args=(), cold=False, run_dir=None):
    """cpus: optional (firecracker_cpus, handler_cpus) taskset lists, e.g. ("2", "4").
    enc_dir: encrypted snapshot to restore instead of ~/fc/ss/base/enc.
    dek_from: snapshot whose manifest the control plane unwraps (default enc_dir); tests use it to hand
      the handler a valid key together with a doctored snapshot, so the handler's own checks are exercised.
    fn_name: the function the control plane expects (--expect-name, and --min-version from the version store).
    gate: reseed gate level run after the first ping (gate.LEVELS).
    snap_dir: snapshot directory (default ~/fc/ss/base). requests: extra function requests sent after the
      gate; each reply goes in row["reply_<cmd>"].
    work: the timed first request ("touch", or "run small" / "run large" for a realistic function).
    ws_file: working set for enc-prefetch (default <snap>/ws.txt). dek_cache: see unwrap().
    handler_args: extra uffd_handler flags (e.g. ["--populate-all"] for the pre-fix startup behaviour).
    cold: evict the snapshot's files from the host page cache first (storage-read cost included).
    run_dir: private directory for this restore's sockets, logs and decrypted VM state (default ~/fc/ss/run).
      When given, the guest's vsock is moved there too (Firecracker's vsock_override), so several clones of
      one snapshot can run at the same time.
    expect_failure: record a failed restore in the row instead of raising.
    control_ms = restore requested -> snapshot load starts (unwrap + handler start + Firecracker start);
    e2e_ms = restore requested -> first request answered (what a caller of a cold function waits)."""
    run = Path(run_dir or RUN)
    run.mkdir(parents=True, exist_ok=True)
    snap = Path(snap_dir or fc.SNAP)
    enc_dir = Path(enc_dir or snap / "enc")
    api_sock, uffd_sock, stats_path = run / "api.sock", run / "uffd.sock", run / "stats.json"
    vsock = run / "v.sock" if run_dir else snap / "v.sock"  # default: the path baked into the snapshot
    state_path = snap / "vm.snap"
    for p in (uffd_sock, stats_path, vsock):
        p.unlink(missing_ok=True)
    row = {"mode": mode, "threads": threads, "spin": spin, "cpus": "/".join(cpus) if cpus else "", "cold": cold}
    if cold:
        drop_page_cache([snap / "vm.mem", snap / "vm.snap", enc_dir / "mem.enc", enc_dir / "tags.bin",
                         enc_dir / envelope.STATE_FILE])
    t_req = time.perf_counter()

    handler = proc = None
    try:
        if mode == "file":
            backend = {"backend_type": "File", "backend_path": str(snap / "vm.mem")}
        else:
            cmd = [str(fc.HANDLER), "--sock", str(uffd_sock), "--mode", mode,
                   "--stats", str(stats_path), "--threads", str(threads)]
            dek = None
            if mode.startswith("plain"):
                cmd += ["--mem", str(snap / "vm.mem")]
            else:
                cmd += ["--snap", str(enc_dir)]
                key_dir = Path(dek_from or enc_dir)
                dek, row["unwrap_ms"], manifest = unwrap(key_dir, cache=dek_cache)
                if dek is not None and manifest.get("state_file"):
                    # The VM state is sealed too: authenticate + decrypt it into the private run dir
                    # (tmpfs in a real deployment) and load that copy, never the one on storage.
                    t = time.perf_counter()
                    state_path = run / "vm.snap"
                    state_path.unlink(missing_ok=True)
                    fd = os.open(state_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(envelope.open_state(key_dir, manifest, dek))
                    row["state_ms"] = (time.perf_counter() - t) * 1e3
                if dek is not None:
                    cmd += ["--key", "-", "--pub", str(envelope.SIGNING_PUB), "--expect-name", fn_name,
                            "--min-version", str(envelope.current_version(fn_name))]
            if mode.endswith("prefetch"):
                cmd += ["--ws", str(ws_file or snap / "ws.txt")]
            if record:
                cmd += ["--record", str(record)]
            if spin:
                cmd += ["--spin"]
            cmd += list(handler_args)
            if cpus:
                cmd = ["taskset", "-c", cpus[1]] + cmd
            handler = subprocess.Popen(cmd, stdin=subprocess.PIPE if dek else subprocess.DEVNULL,
                                       stdout=open(run / "handler.log", "wb"), stderr=subprocess.STDOUT)
            if dek:
                handler.stdin.write(dek)
                handler.stdin.close()
            fc.wait_for(uffd_sock, proc=handler)
            backend = {"backend_type": "Uffd", "backend_path": str(uffd_sock)}

        proc = fc.start_firecracker(api_sock, run / "fc.log", cpus=cpus[0] if cpus else None)
        t0 = time.perf_counter()
        load = {"snapshot_path": str(state_path), "mem_backend": backend, "resume_vm": True}
        if run_dir:
            load["vsock_override"] = {"uds_path": str(vsock)}
        fc.api(api_sock, "PUT", "/snapshot/load", load)
        t1 = time.perf_counter()
        # a cold eager restore reads the whole memory file from disk before the guest runs
        s, f, dropped = fc.connect_and_ping(vsock, proc=proc, timeout=180.0 if cold else 10.0)
        t2 = time.perf_counter()
        row["dropped_connects"] = dropped
        row.update(gatemod.run(vsock, gate, proc=proc))
        tg = time.perf_counter()
        for r in requests:  # "ctl:<cmd>" goes to the agent's control port instead
            row[f"reply_{r}"] = (gatemod.control(vsock, r[4:], proc=proc) if r.startswith("ctl:")
                                 else fc.request(s, f, r))
        if requests:  # probes only (clone experiments): no benchmark touch
            s.close()
            row.update(load_ms=(t1 - t0) * 1e3, first_resp_ms=(t2 - t0) * 1e3, ready_ms=(tg - t0) * 1e3)
            return row
        checksum, guest_ms = fc.request(s, f, work).split()
        t3 = time.perf_counter()
        fc.request(s, f, work)
        t4 = time.perf_counter()
        s.close()
        row.update(load_ms=(t1 - t0) * 1e3, first_resp_ms=(t2 - t0) * 1e3, ready_ms=(tg - t0) * 1e3,
                   touch_ms=(t3 - tg) * 1e3,
                   guest_touch_ms=float(guest_ms), touch2_ms=(t4 - t3) * 1e3, total_ms=(t3 - t0) * 1e3,
                   control_ms=(t0 - t_req) * 1e3, e2e_ms=(t3 - t_req) * 1e3, work=work,
                   checksum=int(checksum) if checksum.isdigit() else checksum)
    except (ConnectionError, TimeoutError, RuntimeError, ValueError) as e:
        if not expect_failure:
            raise
        row["error"] = str(e)
    finally:
        if proc:
            proc.kill()
            proc.wait()
        if handler:
            try:
                rc = handler.wait(timeout=10)
            except subprocess.TimeoutExpired:
                handler.kill()
                rc = "timeout"
            row["handler_rc"] = rc
            if rc != 0:
                lines = (run / "handler.log").read_text(errors="replace").strip().splitlines()
                row["handler_msg"] = lines[-1] if lines else ""

    if handler and stats_path.exists():
        st = json.loads(stats_path.read_text())
        row.update(faults=st["faults"], eexist=st["eexist"], setup_ms=st["setup_ms"],
                   fault_us_avg=st["fault_ns_total"] / max(st["faults"], 1) / 1e3,
                   decrypt_ms=st["decrypt_ns_total"] / 1e6, prefetched=st["pages_prefetched"],
                   integrity_failure_page=st["integrity_failure_page"],
                   **{k: st[k] for k in ("start_manifest_ms", "start_merkle_ms", "start_map_ms",
                                         "start_buffers_ms", "start_total_ms") if k in st})
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["record", "run", "once", "tamper"])
    ap.add_argument("--modes", nargs="+", default=ALL_MODES, choices=ALL_MODES)
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--threads", type=int, default=1)
    ap.add_argument("--gate", choices=gatemod.LEVELS, default="none")
    # Defaults chosen by scripts/fault_latency_probe.sh: spinning + separate pinned cores is ~4x faster
    # for lazy faults under nested virtualization (WSL2 and Azure both nest KVM inside Hyper-V).
    ap.add_argument("--no-spin", dest="spin", action="store_false", help="handler sleeps in poll(2)")
    ap.add_argument("--cpus", default="/".join(fc.CPUS), help="pin as FC_CPUS/HANDLER_CPUS; 'none' to disable")
    ap.add_argument("--dek-cache", action="store_true",
                    help="control plane caches unwrapped DEKs (KEK round trip only on the first restore)")
    ap.add_argument("--cold", action="store_true", help="evict the snapshot from the page cache before every restore")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent.parent / "results" / "restore_laptop.csv"))
    args = ap.parse_args()
    opts = {"threads": args.threads, "spin": args.spin, "gate": args.gate, "cpus": tuple(args.cpus.split("/")) if args.cpus != "none" else None}

    if args.cmd == "record":
        # With --gate full the gate's own pages (agent reseed path, kernel RNG) are in the working set too.
        row = restore_once("plain-lazy", record=fc.SNAP / "ws.txt", gate=args.gate)
        n = len((fc.SNAP / "ws.txt").read_text().split())
        print(f"recorded working set: {n} pages ({n * 4 / 1024:.1f} MiB); restore: {row}")
        return
    if args.cmd == "tamper":
        sys.exit(0 if tamper_test(opts) else 1)
    if args.cmd == "once":  # one restore per mode, printed in full (debugging)
        for mode in args.modes:
            print(restore_once(mode, **opts))
        return

    opts.update(dek_cache=args.dek_cache, cold=args.cold)
    if args.dek_cache:
        unwrap(fc.SNAP / "enc", cache=True)  # warm it once, as a long-running control plane would be
    rows = []
    for rep in range(args.reps):
        for mode in args.modes:  # interleave modes so drift affects them equally
            row = restore_once(mode, **opts)
            row["rep"] = rep
            rows.append(row)
            print(f"rep {rep} {mode:14s} first_resp {row['first_resp_ms']:7.2f} ms  "
                  f"touch {row['touch_ms']:7.2f} ms  total {row['total_ms']:7.2f} ms  e2e {row['e2e_ms']:7.2f} ms")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    keys = sorted({k for r in rows for k in r}, key=lambda k: (k not in ("mode", "rep", "threads"), k))
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {len(rows)} rows to {out}")
    summarize(rows)


def tamper_test(opts):
    """Flips one byte in a working-set page of a copy of the encrypted snapshot. Every encrypted
    mode must refuse that page (handler exits 3, reports the page) and the guest must never answer."""
    ws = [int(x) for x in (fc.SNAP / "ws.txt").read_text().split()]
    page = ws[len(ws) // 2]
    bad = fc.SS / "tampered"
    shutil.rmtree(bad, ignore_errors=True)
    shutil.copytree(fc.SNAP / "enc", bad)
    with open(bad / "mem.enc", "r+b") as fh:
        fh.seek(page * 4096 + 100)
        b = fh.read(1)
        fh.seek(page * 4096 + 100)
        fh.write(bytes([b[0] ^ 0x01]))

    ok = True
    for mode in ("enc-lazy", "enc-eager", "enc-prefetch"):
        row = restore_once(mode, enc_dir=bad, expect_failure=True, **opts)
        caught = (row.get("handler_rc") == 3 and row.get("integrity_failure_page") == page
                  and "checksum" not in row)
        ok &= caught
        print(f"{mode:13s} tampered page {page}: {'DETECTED' if caught else 'MISSED'} "
              f"(handler rc {row.get('handler_rc')}, reported page {row.get('integrity_failure_page')}, "
              f"guest: {row.get('error', 'answered!')})")
    shutil.rmtree(bad)
    return ok


def summarize(rows):
    import statistics
    print(f"\n{'mode':14s} {'first_resp':>11s} {'touch':>9s} {'total':>9s} {'control':>8s} {'e2e':>9s} {'faults':>7s}"
          f"  (medians, ms; e2e = restore requested -> working set touched)")
    for mode in ALL_MODES:
        rs = [r for r in rows if r["mode"] == mode]
        if not rs:
            continue
        med = lambda k: statistics.median(r[k] for r in rs)
        faults = statistics.median(r.get("faults", 0) for r in rs)
        print(f"{mode:14s} {med('first_resp_ms'):11.2f} {med('touch_ms'):9.2f} {med('total_ms'):9.2f} "
              f"{med('control_ms'):8.2f} {med('e2e_ms'):9.2f} {faults:7.0f}")


if __name__ == "__main__":
    main()
