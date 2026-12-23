"""Summarizes a sweep CSV: medians (and IQR) per config and mode, then checks predictions P1-P5 of sweep.py.
Usage (from harness/): python3 ../experiments/sweep_summary.py ../results/sweep_azure.csv
"""
import csv
import statistics
import sys

data = list(csv.DictReader(open(sys.argv[1])))
MODES = [m for m in ["file", "plain-eager", "plain-lazy", "plain-prefetch", "enc-eager", "enc-lazy", "enc-prefetch"]
         if any(r["mode"] == m for r in data)]
configs = sorted({(int(r["mem_mib"]), int(r["ws_mb"])) for r in data})


def sel(mem, ws, mode):
    return [r for r in data if int(r["mem_mib"]) == mem and int(r["ws_mb"]) == ws and r["mode"] == mode]


def med(mem, ws, mode, k="total_ms"):
    vals = [float(r[k]) for r in sel(mem, ws, mode) if r.get(k) not in ("", None)]
    return statistics.median(vals) if vals else float("nan")


def iqr(mem, ws, mode, k="total_ms"):
    q = statistics.quantiles([float(r[k]) for r in sel(mem, ws, mode)], n=4)
    return q[2] - q[0]


print("END TO END ms (restore requested -> working set touched), median [IQR]   (handler startup ms in parentheses)")
print(f"{'config':12s}" + "".join(f"{m:>22s}" for m in MODES))
for mem, ws in configs:
    print(f"m{mem:<4d} w{ws:<4d} " + "".join(
        f"{med(mem, ws, m, 'e2e_ms'):8.0f} [{iqr(mem, ws, m, 'e2e_ms'):4.0f}] ({med(mem, ws, m, 'start_total_ms'):4.0f})" for m in MODES))

print("\nfrom snapshot-load start (total_ms; excludes unwrap + handler startup), median [IQR]   (first response ms)")
print(f"{'config':12s}" + "".join(f"{m:>22s}" for m in MODES))
for mem, ws in configs:
    print(f"m{mem:<4d} w{ws:<4d} " + "".join(
        f"{med(mem, ws, m):8.0f} [{iqr(mem, ws, m):4.0f}] ({med(mem, ws, m, 'first_resp_ms'):4.0f})" for m in MODES))

print("\nhandler detail: faults, µs/fault, decrypt ms, pages prefetched (medians)")
for mem, ws in configs:
    for m in ("plain-lazy", "enc-lazy", "enc-prefetch", "enc-eager"):
        print(f"m{mem:<4d} w{ws:<4d} {m:13s} faults {med(mem, ws, m, 'faults'):7.0f}  "
              f"{med(mem, ws, m, 'fault_us_avg'):6.1f} µs  decrypt {med(mem, ws, m, 'decrypt_ms'):7.1f} ms  "
              f"prefetched {med(mem, ws, m, 'prefetched'):7.0f}  ws_pages {sel(mem, ws, m)[0]['ws_pages']}")

ws_cfg = [c for c in configs if c[0] == 256]
mem_cfg = [c for c in configs if c[1] == 64]
print("\nP2 enc-lazy / plain-lazy:", ", ".join(f"m{m}w{w} {med(m, w, 'enc-lazy') / med(m, w, 'plain-lazy'):.2f}" for m, w in configs))
print("P3 enc-eager - plain-eager (ms):", ", ".join(f"m{m}w{w} {med(m, w, 'enc-eager') - med(m, w, 'plain-eager'):.0f}" for m, w in configs))
E = "e2e_ms"
print("P5 enc-prefetch / file, from load start:", ", ".join(f"m{m}w{w} {med(m, w, 'enc-prefetch') / med(m, w, 'file'):.2f}" for m, w in configs))
print("P5 enc-prefetch / file, END TO END:", ", ".join(f"m{m}w{w} {med(m, w, 'enc-prefetch', E) / med(m, w, 'file', E):.2f}" for m, w in configs))
if "plain-prefetch" in MODES:
    print("P6 enc-prefetch / plain-prefetch, END TO END:", ", ".join(
        f"m{m}w{w} {med(m, w, 'enc-prefetch', E) / med(m, w, 'plain-prefetch', E):.2f} "
        f"(+{med(m, w, 'enc-prefetch', E) - med(m, w, 'plain-prefetch', E):.0f} ms)" for m, w in configs))
    print("P7 plain-prefetch / file, END TO END:", ", ".join(
        f"m{m}w{w} {med(m, w, 'plain-prefetch', E) / med(m, w, 'file', E):.2f}" for m, w in configs))
