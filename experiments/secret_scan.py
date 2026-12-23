"""A1 (storage reader): how many of the function's planted secrets an attacker recovers from snapshot files.

Each snapshot dir was made with make_snapshot.py --plant N (ground truth in <dir>/secrets.json):
  baked   --no-seal   secrets live in the function's memory at snapshot time (what people do today)
  wiped   (sealed)    the agent zeroes its secret buffers before the snapshot (best-effort hygiene)
For each, two attackers scan the plain memory file (vm.mem) and the encrypted one (enc/mem.enc):
  known    knows every secret and searches for its bytes (upper bound on recovery)
  pattern  knows only the format (regex SSK-<48 hex>), like a credential scanner such as truffleHog
  entropy  knows nothing about the format: flags every hex run of >= 32 chars with Shannon entropy
           >= 3.0 bits/char and every base64 run of >= 32 chars with >= 4.5 bits/char (truffleHog's
           thresholds), then counts the planted secrets among the flagged strings. `entropy_flagged` is
           how many distinct strings it flags in total: what an attacker would have to sift through.
The gate design (secrets injected only after restore) keeps them out of the snapshot by construction.
Usage (from harness/): python3 ../experiments/secret_scan.py <snapdir> [<snapdir> ...] [--tag laptop]
"""
import argparse
import csv
import json
import math
import re
from collections import Counter
from pathlib import Path

RESULTS = Path(__file__).resolve().parent.parent / "results"
PATTERN = re.compile(rb"SSK-[0-9a-f]{48}")
HEX_RUN = re.compile(rb"[0-9a-fA-F]{32,}")
B64_RUN = re.compile(rb"[A-Za-z0-9+/=_-]{32,}")


def shannon(s):
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def entropy_candidates(data):
    """Distinct high-entropy strings, as a format-agnostic secret scanner (truffleHog style) finds them."""
    out = set()
    for m in HEX_RUN.finditer(data):
        if shannon(m.group()) >= 3.0:
            out.add(m.group())
    for m in B64_RUN.finditer(data):
        if shannon(m.group()) >= 4.5:
            out.add(m.group())
    return out


def scan(path, secrets):
    data = Path(path).read_bytes()
    known = sum(1 for s in secrets if s in data)
    matches = PATTERN.findall(data)
    pattern = len(set(matches) & set(secrets))
    cands = entropy_candidates(data)
    blob = b"\n".join(cands)
    entropy = sum(1 for s in secrets if s[4:] in blob)  # the random part of each secret, inside a flagged string
    return {"known_recovered": known, "pattern_recovered": pattern, "pattern_copies": len(matches),
            "entropy_recovered": entropy, "entropy_flagged": len(cands)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("snaps", nargs="+")
    ap.add_argument("--tag", default="laptop")
    args = ap.parse_args()

    rows = []
    for d in map(Path, args.snaps):
        secrets = [s.encode() for s in json.loads((d / "secrets.json").read_text())]
        for target, f in (("plain", d / "vm.mem"), ("encrypted", d / "enc" / "mem.enc")):
            r = {"snapshot": d.name, "file": target, "planted": len(secrets), **scan(f, secrets)}
            r["known_pct"] = 100 * r["known_recovered"] / len(secrets)
            rows.append(r)
            print(f"{d.name:12s} {target:9s} known {r['known_recovered']:3d}/{len(secrets)}  "
                  f"pattern {r['pattern_recovered']:3d}/{len(secrets)}  entropy {r['entropy_recovered']:3d}/{len(secrets)} "
                  f"(of {r['entropy_flagged']} flagged strings)  ({r['pattern_copies']} copies in memory)")

    RESULTS.mkdir(exist_ok=True)
    out = RESULTS / f"secret_scan_{args.tag}.csv"
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
