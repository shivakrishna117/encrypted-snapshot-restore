"""End-to-end checks that each A2 (storage tamperer) attack is refused, and where.

  page-flip       one byte of a working-set page's ciphertext        -> handler kills the VM (rc 3)
  manifest-edit   manifest changed without re-signing                 -> control plane refuses to unwrap
                                                                         and the handler refuses it (rc 4)
  wrong-name      snapshot of another function served for "fn"        -> handler refuses (rc 4)
  rollback        older, validly signed version after an update        -> handler refuses (rc 4)
  wrong-key       valid snapshot, DEK of a different snapshot          -> handler kills the VM (rc 3)
  state-flip      one byte of the sealed VM state (vCPU/device state)  -> control plane refuses, nothing starts
  baseline        the untouched current snapshot                       -> restores, checksum matches

Side effect: the rollback case seals a new version of the base snapshot (as a function update would)
and makes it the current ~/fc/ss/base/enc, so benchmarks keep working afterwards.
Usage: python3 security_tests.py [--kek local|azure]
"""
import argparse
import json
import shutil
import sys

import fc
import make_snapshot
import restore
from restore import envelope

OPTS = {"spin": True, "cpus": fc.CPUS}
ENC = fc.SNAP / "enc"
WORK = fc.SS / "sectest"


def check(name, row, want_rc, want_text=None, want_page=None):
    ok = row.get("handler_rc") == want_rc and "checksum" not in row
    if want_text is not None:
        ok &= want_text in (row.get("handler_msg", "") + row.get("error", ""))
    if want_page is not None:
        ok &= row.get("integrity_failure_page") == want_page
    print(f"{'PASS' if ok else 'FAIL'}  {name:14s} handler rc {row.get('handler_rc')}: "
          f"{row.get('handler_msg') or row.get('error', '')}")
    return ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--kek", choices=["local", "azure"], default="local")
    args = ap.parse_args()
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    results = []

    row = restore.restore_once("enc-lazy", **OPTS)
    good_sum = row["checksum"]
    print(f"PASS  baseline       restored, checksum {good_sum}, unwrap {row['unwrap_ms']:.1f} ms")

    # page-flip: covered by restore.tamper_test (all three encrypted modes).
    results.append(restore.tamper_test(OPTS))

    # manifest-edit: bump the version in the JSON without re-signing.
    bad = WORK / "manifest_edit"
    shutil.copytree(ENC, bad)
    m = json.loads((bad / "manifest.json").read_text())
    m["version"] += 100
    (bad / "manifest.json").write_text(json.dumps(m, indent=2))
    row = restore.restore_once("enc-lazy", enc_dir=bad, expect_failure=True, **OPTS)
    ok = "signature is invalid" in row.get("error", "") and "handler_rc" not in row
    print(f"{'PASS' if ok else 'FAIL'}  manifest-edit  control plane: {row.get('error')}")
    results.append(ok)
    row = restore.restore_once("enc-lazy", enc_dir=bad, dek_from=ENC, expect_failure=True, **OPTS)
    results.append(check("manifest-edit", row, 4, "signature is invalid"))

    # state-flip: one byte of the sealed VM state file (registers, device state).
    bad = WORK / "state_flip"
    shutil.copytree(ENC, bad)
    blob = bytearray((bad / envelope.STATE_FILE).read_bytes())
    blob[len(blob) // 2] ^= 0x01
    (bad / envelope.STATE_FILE).write_bytes(blob)
    row = restore.restore_once("enc-lazy", enc_dir=bad, expect_failure=True, **OPTS)
    ok = "vm state failed authentication" in row.get("error", "") and "handler_rc" not in row
    print(f"{'PASS' if ok else 'FAIL'}  state-flip     control plane: {row.get('error')}")
    results.append(ok)

    # wrong-name: the control plane asks for function "other" but gets fn's snapshot.
    row = restore.restore_once("enc-lazy", fn_name="other", expect_failure=True, **OPTS)
    results.append(check("wrong-name", row, 4, "expected \"other\""))

    # rollback: seal a newer version (function update), then try to restore the old one.
    old = WORK / "old"
    shutil.copytree(ENC, old)
    newer = WORK / "newer"
    make_snapshot.encrypt_and_seal(fc.SNAP / "vm.mem", newer, "fn", args.kek)
    row = restore.restore_once("enc-lazy", enc_dir=old, expect_failure=True, **OPTS)
    results.append(check("rollback", row, 4, "rollback"))

    # wrong-key: the old snapshot's DEK used with the newer snapshot.
    row = restore.restore_once("enc-eager", enc_dir=newer, dek_from=old, expect_failure=True, **OPTS)
    results.append(check("wrong-key", row, 3))

    # The newer version becomes the current snapshot; it must restore with the same memory.
    shutil.rmtree(ENC)
    shutil.move(str(newer), ENC)
    row = restore.restore_once("enc-lazy", **OPTS)
    ok = row.get("checksum") == good_sum
    print(f"{'PASS' if ok else 'FAIL'}  new-version    v{envelope.current_version('fn')} restores, checksum {row.get('checksum')}")
    results.append(ok)

    shutil.rmtree(WORK)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
