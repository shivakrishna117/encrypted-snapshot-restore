"""A3 (clone observer): how many clones restored from one snapshot produce the same "random" values.

Each clone is restored from the same snapshot, optionally passes the reseed gate, then answers `rng`
(16 bytes each from os.urandom, Python random, OpenSSL RAND_bytes) and `invoke`. Gate levels:
  none    nothing after restore (only what Firecracker's VMGenID does to the guest kernel by itself)
  kernel  host entropy into the kernel CRNG only (RNDADDENTROPY + RNDRESEEDCRNG)
  full    the whole gate: kernel + Python random + OpenSSL + new instance id + secret

dup rate = fraction of clones whose value also appears in another clone (0 = all unique, 1 = all shared).
Usage (from harness/, via scripts/py.sh):
  python3 ../experiments/clone_dups.py --clones 1000 [--gates none kernel full] [--snap ~/fc/ss/clone]
Make the snapshot first: python3 make_snapshot.py --out ~/fc/ss/clone --ws-mb 8 --name clone
"""
import argparse
import csv
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import gate  # noqa: E402
import restore  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
SOURCES = ["urandom", "py_random", "openssl", "uuid4", "instance_id"]


def dup_rate(values):
    counts = Counter(values)
    return sum(1 for v in values if counts[v] > 1) / len(values), len(counts)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--clones", type=int, default=1000)
    ap.add_argument("--gates", nargs="+", default=gate.LEVELS, choices=gate.LEVELS)
    ap.add_argument("--snap", default=str(fc.SS / "clone"))
    ap.add_argument("--mode", default="file", help="restore mode (does not affect RNG state)")
    ap.add_argument("--tag", default="laptop")
    args = ap.parse_args()

    raw, summary = [], []
    for level in args.gates:
        rows = []
        t = time.monotonic()
        for i in range(args.clones):
            row = restore.restore_once(args.mode, cpus=fc.CPUS, spin=True, gate=level, snap_dir=args.snap,
                                       fn_name="clone", requests=("rng", "invoke"))
            g, iid, ur, pr, ossl, u4 = row["reply_rng"].split()
            rows.append({"gate": level, "clone": i, "gate_state": g, "instance_id": iid, "urandom": ur,
                         "py_random": pr, "openssl": ossl, "uuid4": u4, "invoke": row["reply_invoke"],
                         "ready_ms": round(row["ready_ms"], 3), "gate_ms": round(row.get("gate_ms", 0), 3)})
            if (i + 1) % 100 == 0:
                print(f"  {level}: {i + 1}/{args.clones} clones ({time.monotonic() - t:.0f} s)", flush=True)
        raw += rows
        s = {"gate": level, "clones": len(rows)}
        for src in SOURCES:
            s[f"{src}_dup_rate"], s[f"{src}_distinct"] = dup_rate([r[src] for r in rows])
        s["invoke_served"] = sum(r["invoke"] != "NOTREADY" for r in rows)
        s["median_gate_ms"] = sorted(r["gate_ms"] for r in rows)[len(rows) // 2]
        summary.append(s)
        print(f"{level:7s} " + "  ".join(f"{src} dup {s[f'{src}_dup_rate']:.3f} ({s[f'{src}_distinct']} distinct)"
                                         for src in SOURCES) + f"  invoke served {s['invoke_served']}", flush=True)

    RESULTS.mkdir(exist_ok=True)
    for name, data in ((f"clone_dups_{args.tag}_raw.csv", raw), (f"clone_dups_{args.tag}.csv", summary)):
        with (RESULTS / name).open("w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
    print(f"wrote results/clone_dups_{args.tag}.csv and _raw.csv")


if __name__ == "__main__":
    main()
