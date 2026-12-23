"""Concurrent cold starts: N clones of one snapshot restored at the same moment (a burst of requests for a
cold function), for N in 1, 2, 4, 8, 16, 32, 50.

Snapshot: the image function (512 MiB guest, ~13 MB working set recorded with the gate), as in coldstart.py.
Configs per burst:
  file             Firecracker File backend, unencrypted, no gate
  plain-prefetch   unencrypted working-set prefetch, no gate (control)
  secure           enc-prefetch + full reseed gate + DEK cache (our full stack)
Each clone gets its own run directory and vsock path (Firecracker's vsock_override), its own handler
process, and the handlers sleep in poll() (no busy-polling: N spinning handlers on 4 vCPUs would measure
CPU contention, not restore). Nothing is pinned. All N clones start from one barrier; per clone we record
e2e_ms (restore requested -> first response of `run small`). Burst latency = the slowest clone's e2e;
restores/s = N / burst latency. (burst_wall_ms in the CSV also includes tearing the VMs down.)

Usage (from harness/): python3 ../experiments/concurrency.py [--ns 1 2 4 8 16 32 50] [--reps 3] [--tag azure]
Needs the snapshot: python3 ../experiments/concurrency.py --build (or coldstart.py has made ~/fc/ss/cold/image).
"""
import argparse
import csv
import shutil
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import restore  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
HARNESS = Path(__file__).resolve().parent.parent / "harness"
SNAP, NAME = fc.SS / "cold" / "image", "cold_image"
CONFIGS = {
    "file": dict(mode="file"),
    "plain-prefetch": dict(mode="plain-prefetch"),
    "secure": dict(mode="enc-prefetch", gate="full", dek_cache=True),
}


def build(kek):
    p = subprocess.run([sys.executable, "make_snapshot.py", "--mem-mib", "512", "--ws-mb", "0", "--fn", "image",
                        "--out", str(SNAP), "--name", NAME, "--kek", kek], cwd=HARNESS, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(p.stdout[-1500:] + p.stderr[-3000:])
    restore.restore_once("plain-lazy", record=SNAP / "ws.txt", snap_dir=SNAP, fn_name=NAME, work="run small", gate="full")


def burst(n, cfg, rep):
    base = fc.SS / "conc"
    shutil.rmtree(base, ignore_errors=True)
    barrier = threading.Barrier(n + 1)
    rows = [None] * n

    def one(i):
        barrier.wait()
        try:
            r = restore.restore_once(snap_dir=SNAP, fn_name=NAME, work="run small", run_dir=base / f"c{i}",
                                     spin=False, cpus=None, expect_failure=True, **CONFIGS[cfg])
        except Exception as e:  # noqa: BLE001  (a crashed clone is a result, not a reason to stop the burst)
            r = {"error": f"{type(e).__name__}: {e}"}
        rows[i] = r

    threads = [threading.Thread(target=one, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    barrier.wait()
    t0 = time.perf_counter()
    for t in threads:
        t.join()
    wall = (time.perf_counter() - t0) * 1e3
    out = []
    for i, r in enumerate(rows):
        out.append({"config": cfg, "n": n, "rep": rep, "clone": i, "e2e_ms": r.get("e2e_ms"),
                    "unwrap_ms": r.get("unwrap_ms"), "gate_ms": r.get("gate_ms"), "error": r.get("error", ""),
                    "handler_rc": r.get("handler_rc", ""), "burst_wall_ms": wall, "checksum": r.get("checksum", "")})
    shutil.rmtree(base, ignore_errors=True)
    return out


def pct(vals, q):
    vals = sorted(vals)
    return vals[min(len(vals) - 1, int(round(q * (len(vals) - 1))))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ns", type=int, nargs="+", default=[1, 2, 4, 8, 16, 32, 50])
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--tag", default="laptop")
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--kek", default="local", choices=["local", "azure"])
    args = ap.parse_args()
    if args.build or not (SNAP / "ws.txt").exists():
        build(args.kek)
    restore.unwrap(SNAP / "enc", cache=True)
    for cfg in CONFIGS:  # warm-up bursts, discarded: the first restores pay one-off costs (page cache, imports)
        burst(2, cfg, -1)

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"concurrency_{args.tag}.csv"
    rows = []
    print(f"{'config':15s} {'N':>3s} {'p50':>7s} {'p95':>7s} {'max':>7s} {'restores/s':>10s} errors   (ms, all clones of all reps)")
    for n in args.ns:
        for rep in range(args.reps):
            for cfg in CONFIGS:  # interleaved
                rows += burst(n, cfg, rep)
        for cfg in CONFIGS:
            rs = [r for r in rows if r["config"] == cfg and r["n"] == n]
            ok = [r["e2e_ms"] for r in rs if r["e2e_ms"] is not None]
            peaks = [max(r["e2e_ms"] for r in rs if r["rep"] == k and r["e2e_ms"] is not None)
                      for k in {r["rep"] for r in rs if r["e2e_ms"] is not None}]
            peak = statistics.median(peaks) if peaks else float("nan")
            errs = len(rs) - len(ok)
            if ok:
                print(f"{cfg:15s} {n:3d} {pct(ok, .5):7.0f} {pct(ok, .95):7.0f} {max(ok):7.0f} "
                      f"{n / peak * 1e3:10.1f} {errs}", flush=True)
            else:
                print(f"{cfg:15s} {n:3d} all {len(rs)} failed: {rs[0]['error'][:120]}", flush=True)
        with out.open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    ids = {r["checksum"] for r in rows if r["checksum"]}
    print(f"outputs identical: {len(ids) == 1}; wrote {out}")


if __name__ == "__main__":
    main()
