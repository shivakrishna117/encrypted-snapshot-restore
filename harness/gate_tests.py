"""End-to-end checks of the reseed gate on the sealed base snapshot.

  no-gate         restored clone, nothing sent                    -> invoke refused (NOTREADY)
  secret-first    secret sent before any reseed                   -> agent refuses it, invoke refused
  kernel-only     kernel CRNG reseeded, user space not            -> invoke still refused
  full-gate       reseed + secret                                 -> invoke served, instance id = the host's
  two-clones      two full-gate clones                            -> different instance ids and tokens
Usage: python3 gate_tests.py [--mode enc-prefetch]
"""
import argparse
import sys

import fc
import restore

OPTS = {"spin": True, "cpus": fc.CPUS}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="enc-prefetch", choices=restore.ALL_MODES)
    args = ap.parse_args()
    results = []

    def check(name, ok, detail):
        print(f"{'PASS' if ok else 'FAIL'}  {name:13s} {detail}")
        results.append(ok)

    r = restore.restore_once(args.mode, requests=("invoke", "rng"), **OPTS)
    check("no-gate", r["reply_invoke"] == "NOTREADY" and r["reply_rng"].startswith("sealed "),
          f"invoke -> {r['reply_invoke']}, gate state {r['reply_rng'].split()[0]}")

    r = restore.restore_once(args.mode, requests=("ctl:secret " + "00" * 32, "invoke"), **OPTS)
    check("secret-first", r["reply_ctl:secret " + "00" * 32].startswith("REFUSED") and r["reply_invoke"] == "NOTREADY",
          f"secret -> {r['reply_ctl:secret ' + '00' * 32]}, invoke -> {r['reply_invoke']}")

    r = restore.restore_once(args.mode, gate="kernel", requests=("invoke",), **OPTS)
    check("kernel-only", r["reply_invoke"] == "NOTREADY", f"invoke -> {r['reply_invoke']}")

    clones = [restore.restore_once(args.mode, gate="full", requests=("invoke", "rng"), **OPTS) for _ in range(2)]
    a, b = clones
    check("full-gate", all(len(c["reply_invoke"]) == 64 and c["reply_rng"].split()[1] == c["instance_id"]
                           for c in clones),
          f"invoke served, gate {a['gate_ms']:.2f} ms (guest reseed {a['guest_reseed_ms']:.2f} ms), "
          f"ready {a['ready_ms']:.1f} ms after load")
    check("two-clones", a["instance_id"] != b["instance_id"] and a["reply_invoke"] != b["reply_invoke"]
          and a["reply_rng"].split()[2:] != b["reply_rng"].split()[2:],
          f"ids {a['instance_id']} / {b['instance_id']}")

    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
