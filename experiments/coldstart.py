"""End-to-end cold start, broken into its parts: what a caller of a cold function actually waits for.

Function: image thumbnailer (agent/functions.py), small input, 512 MiB guest, snapshot sealed under --kek.
  baseline        Firecracker File backend, unencrypted, no gate (what Firecracker gives you today)
  plain+prefetch  unencrypted working-set prefetch, no gate: the control that separates what prefetch
                  buys from what the security mechanisms cost
  secure          enc-prefetch + full reseed gate, DEK unwrapped from the KEK on every restore
  secure+cache    the same, with the control plane caching unwrapped DEKs (signature still checked)
Parts (ms): unwrap (signature + Key Vault), start (handler + Firecracker processes), load (snapshot load
API), resume (load done -> guest answers ping), gate (entropy -> ACK -> secret), request (first `run`).

Usage (from harness/): python3 ../experiments/coldstart.py [--reps 10] [--kek azure|local] [--tag azure]
"""
import argparse
import csv
import statistics
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import restore  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
HARNESS = Path(__file__).resolve().parent.parent / "harness"
CONFIGS = {
    "baseline": dict(mode="file"),
    "plain+prefetch": dict(mode="plain-prefetch"),
    "secure": dict(mode="enc-prefetch", gate="full"),
    "secure+cache": dict(mode="enc-prefetch", gate="full", dek_cache=True),
}
# Handler before the 1 Nov fix: pre-read the whole encrypted memory file at startup in every mode.
OLD = {"secure+cache (pre-fix)": dict(mode="enc-prefetch", gate="full", dek_cache=True, handler_args=["--populate-all"])}
PARTS = ["unwrap", "start", "load", "resume", "gate", "request"]


def parts(r):
    unwrap = r.get("unwrap_ms") or 0.0
    return {"unwrap": unwrap, "start": r["control_ms"] - unwrap, "load": r["load_ms"],
            "resume": r["first_resp_ms"] - r["load_ms"], "gate": r.get("gate_ms") or 0.0,
            "request": r["touch_ms"]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--kek", choices=["azure", "local"], default="local")
    ap.add_argument("--tag", default="laptop")
    ap.add_argument("--with-prefix", action="store_true", help="also run the pre-fix handler startup")
    args = ap.parse_args()
    configs = {**CONFIGS, **(OLD if args.with_prefix else {})}

    d, name = fc.SS / "cold" / "image", "cold_image"
    p = subprocess.run([sys.executable, "make_snapshot.py", "--mem-mib", "512", "--ws-mb", "0", "--fn", "image",
                        "--out", str(d), "--name", name, "--kek", args.kek], cwd=HARNESS, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(p.stdout[-1500:] + p.stderr[-3000:])
    # Recorded with the gate, so the pages the gate touches are prefetched as well.
    restore.restore_once("plain-lazy", record=d / "ws.txt", snap_dir=d, fn_name=name, work="run small", gate="full")
    restore.unwrap(d / "enc", cache=True)  # warm the cache once, as a long-running control plane would

    rows = []
    for rep in range(args.reps):
        for cfg, kw in configs.items():
            r = restore.restore_once(cpus=fc.CPUS, spin=True, snap_dir=d, fn_name=name, work="run small", **kw)
            rows.append({"config": cfg, "rep": rep, **{f"{k}_ms": v for k, v in parts(r).items()},
                         "e2e_ms": r["e2e_ms"], "checksum": r["checksum"],
                         **{k: r.get(k, 0) for k in ("start_manifest_ms", "start_merkle_ms", "start_map_ms",
                                                     "start_buffers_ms", "start_total_ms", "setup_ms")}})

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"coldstart_{args.tag}.csv"
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{'config':24s}" + "".join(f"{p:>9s}" for p in PARTS) + f"{'e2e':>9s}   (medians, ms)")
    for cfg in configs:
        rs = [r for r in rows if r["config"] == cfg]
        med = lambda k: statistics.median(r[k] for r in rs)
        print(f"{cfg:24s}" + "".join(f"{med(p + '_ms'):9.1f}" for p in PARTS) + f"{med('e2e_ms'):9.1f}")
    print("handler startup (medians, ms): " + "  ".join(
        f"{cfg}: manifest {statistics.median(r['start_manifest_ms'] for r in rows if r['config'] == cfg):.1f} "
        f"merkle {statistics.median(r['start_merkle_ms'] for r in rows if r['config'] == cfg):.1f} "
        f"map {statistics.median(r['start_map_ms'] for r in rows if r['config'] == cfg):.1f} "
        f"buffers {statistics.median(r['start_buffers_ms'] for r in rows if r['config'] == cfg):.1f} "
        f"total {statistics.median(r['start_total_ms'] for r in rows if r['config'] == cfg):.1f}"
        for cfg in configs if cfg.startswith("secure")))
    print(f"outputs identical: {len({r['checksum'] for r in rows}) == 1}; wrote {out}")


if __name__ == "__main__":
    main()
