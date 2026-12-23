"""Demo for the video: each step prints what it shows, runs, and waits for Enter (so you can talk over it).

  1. Restore speed: one restore each in file / enc-lazy / enc-prefetch, end to end
  2. Tampering: one flipped byte in a working-set page -> the handler kills the VM
  3. Secrets: scan the plain vs the encrypted snapshot file for 100 planted secrets
  4. Clones: Python random / OpenSSL output of 2 clones without the gate, then with the gate

Needs the snapshots from scripts/phase3.sh (base, clone, sec_baked) and ws.txt (restore.py record).
Usage (WSL): bash scripts/py.sh demo.py [--no-pause]
"""
import argparse
import json
import sys
from pathlib import Path

import fc
import restore

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "experiments"))
import secret_scan  # noqa: E402

OPTS = {"spin": True, "cpus": fc.CPUS}
BOLD, DIM, RED, GREEN, END = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[0m"
PAUSE = True


def step(n, title, what):
    print(f"\n{BOLD}=== {n}. {title} ==={END}\n{DIM}{what}{END}")
    if PAUSE:
        input(f"{DIM}[Enter to run]{END}")


def main():
    global PAUSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-pause", action="store_true")
    PAUSE = not ap.parse_args().no_pause

    step(1, "Restore speed", "Same snapshot, three ways. Times are end to end: restore requested -> 64 MB working set touched.")
    restore.unwrap(fc.SNAP / "enc", cache=True)
    for mode in ("file", "enc-lazy", "enc-prefetch"):  # warm-up, not shown: first restores pay one-off costs
        restore.restore_once(mode, dek_cache=True, **OPTS)
    for mode, label in (("file", "Firecracker, unencrypted"), ("enc-lazy", "ours, decrypt on first touch"),
                        ("enc-prefetch", "ours, with working-set prefetch")):
        r = restore.restore_once(mode, dek_cache=True, **OPTS)
        print(f"  {label:34s} {r['e2e_ms']:7.0f} ms   (page faults served by our handler: {r.get('faults', '-')})")

    step(2, "Tampering", "Flip one byte of one page of the encrypted snapshot, then restore it in each encrypted mode.")
    ok = restore.tamper_test(OPTS)
    print(f"  {GREEN + 'every encrypted mode refused the page and killed the VM' if ok else RED + 'NOT DETECTED'}{END}")

    step(3, "Secrets at rest", "The function held 100 secrets when the snapshot was taken. Search both files for them.")
    d = fc.SS / "sec_baked"
    secrets = [s.encode() for s in json.loads((d / "secrets.json").read_text())]
    for label, f in (("plain snapshot (vm.mem)", d / "vm.mem"), ("our encrypted snapshot (mem.enc)", d / "enc" / "mem.enc")):
        r = secret_scan.scan(f, secrets)
        colour = RED if r["known_recovered"] else GREEN
        print(f"  {label:34s} {colour}{r['known_recovered']:3d} / 100 secrets recovered{END}")

    step(4, "Clone uniqueness", "Two clones of one snapshot each print 16 bytes from Python random and from OpenSSL.")
    for gate, label in (("none", "without the reseed gate"), ("full", "with the reseed gate")):
        print(f"  {BOLD}{label}{END}")
        for i in range(2):
            r = restore.restore_once("file", gate=gate, snap_dir=fc.SS / "clone", fn_name="clone",
                                     requests=("rng", "invoke"), **OPTS)
            py, ossl = r["reply_rng"].split()[3:5]  # works with and without the uuid4 field
            inv = r["reply_invoke"]
            print(f"    clone {i + 1}: python {py[:16]}…  openssl {ossl[:16]}…  request: "
                  f"{(RED + 'NOTREADY' + END) if inv == 'NOTREADY' else (GREEN + 'served' + END)}")
    print(f"\n{BOLD}Done.{END}")


if __name__ == "__main__":
    main()
