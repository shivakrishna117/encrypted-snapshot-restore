"""Prints per-mode medians of the numeric columns in a restore CSV.
Usage: python3 summarize.py results.csv [col ...]"""
import csv
import statistics
import sys

DEFAULT_COLS = ["load_ms", "first_resp_ms", "touch_ms", "total_ms", "setup_ms", "decrypt_ms", "faults", "fault_us_avg"]


def main():
    path, cols = sys.argv[1], sys.argv[2:] or DEFAULT_COLS
    rows = list(csv.DictReader(open(path)))
    modes = list(dict.fromkeys(r["mode"] for r in rows))
    print(f"{'mode':13s}" + "".join(f"{c:>15s}" for c in cols) + f"   n  (medians)")
    for m in modes:
        rs = [r for r in rows if r["mode"] == m]
        cells = []
        for c in cols:
            vals = [float(r[c]) for r in rs if r.get(c) not in (None, "")]
            cells.append(f"{statistics.median(vals):15.2f}" if vals else f"{'-':>15s}")
        print(f"{m:13s}" + "".join(cells) + f"  {len(rs):2d}")


if __name__ == "__main__":
    main()
