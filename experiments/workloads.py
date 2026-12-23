"""Realistic functions + working-set drift.

For each function (json, image, ml; agent/functions.py) in a 512 MiB guest: one snapshot taken after
init, two recorded working sets (one per input: small, large), then for each input every round restores
  file                 Firecracker File backend, unencrypted (reference)
  plain-prefetch:<in>  unencrypted prefetch of the working set recorded with that input (control)
  enc-eager            decrypt + verify everything before resuming
  enc-lazy             decrypt + verify on first touch
  enc-prefetch:small   prefetch the working set recorded with the small input
  enc-prefetch:large   prefetch the working set recorded with the large input
So prefetch is measured both with a matching working set and with a mismatched one (drift): the pages
the recording missed are served lazily (still verified), the extra ones are installed but unused.
warm_ms (the same request again in the restored VM) is the no-cold-start reference.

Usage (from harness/): python3 ../experiments/workloads.py [--reps 10] [--fns json image ml] [--tag laptop]
"""
import argparse
import csv
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "harness"))
import fc  # noqa: E402
import restore  # noqa: E402

RESULTS = Path(__file__).resolve().parent.parent / "results"
HARNESS = Path(__file__).resolve().parent.parent / "harness"
INPUTS = ["small", "large"]
VARIANTS = ["file", "plain-prefetch:small", "plain-prefetch:large", "enc-eager", "enc-lazy",
            "enc-prefetch:small", "enc-prefetch:large"]


def build(fn, mem):
    d = fc.SS / "wl" / fn
    name = f"wl_{fn}"
    t = time.monotonic()
    p = subprocess.run([sys.executable, "make_snapshot.py", "--mem-mib", str(mem), "--ws-mb", "0", "--fn", fn,
                        "--out", str(d), "--name", name, "--kek", "local"], cwd=HARNESS, capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"make_snapshot {fn} failed:\n{p.stdout[-1500:]}\n{p.stderr[-3000:]}")
    sizes = {}
    for inp in INPUTS:
        restore.restore_once("plain-lazy", record=d / f"ws_{inp}.txt", snap_dir=d, fn_name=name, work=f"run {inp}")
        sizes[inp] = len((d / f"ws_{inp}.txt").read_text().split())
    print(f"built {fn}: working set small {sizes['small']} pages, large {sizes['large']} pages "
          f"({time.monotonic() - t:.0f} s)", flush=True)
    return d, name, sizes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--fns", nargs="+", default=["json", "image", "ml"])
    ap.add_argument("--mem", type=int, default=512)
    ap.add_argument("--tag", default="laptop")
    args = ap.parse_args()

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"workloads_{args.tag}.csv"
    rows = []
    for fn in args.fns:
        d, name, sizes = build(fn, args.mem)
        for rep in range(args.reps):
            for inp in INPUTS:
                for v in VARIANTS:
                    mode, _, ws_from = v.partition(":")
                    row = restore.restore_once(mode, cpus=fc.CPUS, spin=True, snap_dir=d, fn_name=name,
                                               work=f"run {inp}",
                                               ws_file=d / f"ws_{ws_from}.txt" if ws_from else None)
                    row.update(fn=fn, input=inp, variant=v, ws_from=ws_from, rep=rep, warm_ms=row["touch2_ms"],
                               ws_pages_small=sizes["small"], ws_pages_large=sizes["large"])
                    rows.append(row)
        for inp in INPUTS:
            rs = [r for r in rows if r["fn"] == fn and r["input"] == inp]
            digests = {r["checksum"] for r in rs}
            med = lambda v, k: statistics.median(r.get(k) or 0 for r in rs if r["variant"] == v)
            print(f"  {fn:5s} {inp:5s} warm {med('file', 'warm_ms'):6.1f} ms | " + "  ".join(
                f"{v} {med(v, 'e2e_ms'):6.0f} ms ({med(v, 'faults'):5.0f} f)" for v in VARIANTS)
                + f"  | outputs identical: {len(digests) == 1}", flush=True)
        keys = sorted({k for r in rows for k in r}, key=lambda k: (k not in ("fn", "input", "variant", "rep"), k))
        with out.open("w", newline="") as fh:  # rewritten after every function: partial results survive
            w = csv.DictWriter(fh, fieldnames=keys)
            w.writeheader()
            w.writerows(rows)
    print(f"wrote {len(rows)} rows to {out}")


if __name__ == "__main__":
    main()
