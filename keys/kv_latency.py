"""Measures Key Vault wrap/unwrap latency for a 32-byte DEK: the first (cold) call, which includes
getting a token from `az`, and warm calls as a long-running control plane would see them.
Usage: python kv_latency.py [--n 50] [--backend azure|local] [--tag vm]  (writes ../results/kv_latency_<backend>[_tag].csv)"""
import argparse
import csv
import os
import statistics
import time
from pathlib import Path

import envelope


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=50)
    ap.add_argument("--backend", choices=["azure", "local"], default="azure")
    ap.add_argument("--tag", default="", help="suffix for the CSV name, e.g. vm")
    args = ap.parse_args()

    t = time.perf_counter()
    kek = envelope.get_kek(args.backend)
    init_ms = (time.perf_counter() - t) * 1e3
    rows = []
    for i in range(args.n):
        dek = os.urandom(32)
        t = time.perf_counter()
        key_id, wrapped = kek.wrap(dek)
        t1 = time.perf_counter()
        assert kek.unwrap(key_id, wrapped) == dek
        t2 = time.perf_counter()
        rows.append({"i": i, "wrap_ms": (t1 - t) * 1e3, "unwrap_ms": (t2 - t1) * 1e3})

    out = Path(__file__).resolve().parent.parent / "results" / f"kv_latency_{args.backend}{args.tag and '_' + args.tag}.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["i", "wrap_ms", "unwrap_ms"])
        w.writeheader()
        w.writerows(rows)
    warm = [r["unwrap_ms"] for r in rows[1:]]
    print(f"{args.backend}: client init {init_ms:.0f} ms, first wrap {rows[0]['wrap_ms']:.0f} ms, "
          f"first unwrap {rows[0]['unwrap_ms']:.1f} ms, warm unwrap median {statistics.median(warm):.1f} ms "
          f"(p95 {sorted(warm)[int(len(warm) * 0.95) - 1]:.1f}) -> {out}")


if __name__ == "__main__":
    main()
