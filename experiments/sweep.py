"""Phase 4 sweeps: restore time vs working-set size and vs guest memory size, all modes.

Configs (guest MiB, working-set MB): WS sweep (256, 8/32/64/128) and memory sweep (256/512/1024, 64).
Each config gets its own snapshot (~/fc/ss/sweep/m<mem>_w<ws>, own function name, local KEK; the DEK
unwrap is outside the timed path anyway), a recorded working set, then --reps rounds of every mode,
interleaved so drift hits all modes alike.

Predictions written before the run:
  P1 plain-lazy and enc-lazy grow linearly with WS (one fault per WS page) and stay flat in memory size.
  P2 enc-lazy ≈ plain-lazy at every point (decrypt+verify ~1-4 µs/page << fault cost).
  P3 plain-eager and enc-eager grow linearly with memory size (copy/decrypt everything) and stay
     ~flat in WS size; enc-eager - plain-eager ≈ decrypting the whole guest.
  P4 enc-prefetch grows with WS but stays flat in memory size, so its gap to enc-eager widens with memory.
  P5 enc-prefetch stays within ~1.3x of the File backend at every point.
Added 14 Nov, before the re-run with plain-prefetch and end-to-end timing (e2e_ms = restore requested ->
working set touched; the first run's total_ms started at snapshot load and hid handler startup):
  P6 enc-prefetch stays within 1.15x of plain-prefetch end to end at every point: the encryption cost on
     the prefetch path is decrypt+verify (~1.5-2 us/page of working set) plus the Merkle check (grows
     with guest memory), nothing else.
  P7 plain-prefetch is at least as fast as the File backend end to end at every point (prefetch replaces
     per-page EPT/file faults with bulk installs), so any enc-prefetch win over File is prefetch's doing.
Extra points: --only big runs (2048 MiB, 64 MB) and --append adds its rows to the existing CSV.
Usage (from harness/): python3 ../experiments/sweep.py [--reps 10] [--tag azure] [--only ws|mem]
"""
import argparse
import csv
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import restore  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
HARNESS = Path(__file__).resolve().parent.parent / "harness"
WS_SWEEP = [(256, 8), (256, 32), (256, 64), (256, 128)]
MEM_SWEEP = [(256, 64), (512, 64), (1024, 64)]
BIG = [(2048, 64)]


def build(mem, ws):
    d = fc.SS / "sweep" / f"m{mem}_w{ws}"
    name = f"sw_m{mem}_w{ws}"
    t = time.monotonic()
    subprocess.run([sys.executable, "make_snapshot.py", "--mem-mib", str(mem), "--ws-mb", str(ws), "--out", str(d),
                    "--name", name, "--kek", "local"], cwd=HARNESS, check=True, capture_output=True)
    restore.restore_once("plain-lazy", record=d / "ws.txt", snap_dir=d, fn_name=name)
    pages = len((d / "ws.txt").read_text().split())
    print(f"built m{mem} w{ws}: {pages} WS pages ({time.monotonic() - t:.0f} s)", flush=True)
    return d, name, pages


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--tag", default="laptop")
    ap.add_argument("--only", choices=["ws", "mem", "big"])
    ap.add_argument("--append", action="store_true", help="keep the rows already in the CSV")
    args = ap.parse_args()
    configs = {"ws": WS_SWEEP, "mem": MEM_SWEEP, "big": BIG}.get(args.only) or list(dict.fromkeys(WS_SWEEP + MEM_SWEEP))

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"sweep_{args.tag}.csv"
    rows = []
    if args.append and out.exists():
        with out.open(newline="") as fh:
            rows = [{k: (int(v) if k in ("mem_mib", "ws_mb") else v) for k, v in r.items()} for r in csv.DictReader(fh)]
        rows = [r for r in rows if (r["mem_mib"], r["ws_mb"]) not in configs]
    for mem, ws in configs:
        d, name, pages = build(mem, ws)
        for rep in range(args.reps):
            for mode in restore.ALL_MODES:
                row = restore.restore_once(mode, cpus=fc.CPUS, spin=True, snap_dir=d, fn_name=name)
                row.update(rep=rep, mem_mib=mem, ws_mb=ws, ws_pages=pages)
                rows.append(row)
        med = lambda m: sorted(float(r["e2e_ms"]) for r in rows if r["mode"] == m and r["mem_mib"] == mem
                               and r["ws_mb"] == ws)[args.reps // 2]
        print(f"  m{mem} w{ws}: " + "  ".join(f"{m} {med(m):.0f}" for m in restore.ALL_MODES), flush=True)
        keys = sorted({k for r in rows for k in r}, key=lambda k: (k not in ("mem_mib", "ws_mb", "mode", "rep"), k))
        with out.open("w", newline="") as fh:  # rewrite after every config: partial results survive
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
    print(f"wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main()
