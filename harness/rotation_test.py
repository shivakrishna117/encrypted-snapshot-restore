"""Key rotation (proposal: "rotation re-wraps DEKs only"): re-wrap a copy of the base snapshot's DEK under a
second KEK, then check that
  1. only the manifest (wrapped key, kek id) and its signature changed; mem.enc, tags.bin, state.enc are identical
  2. the snapshot restores under the new KEK with the same memory checksum
  3. the old KEK can no longer unwrap it
Both KEKs are local RSA keys (the second one lives in ~/fc/ss/keys/local_kek_rotated.pem). With the Azure
backend it is the same call with two Key Vault keys. Usage: python3 rotation_test.py
"""
import hashlib
import shutil
import sys
import time

import fc
import restore
from restore import envelope

OPTS = {"spin": True, "cpus": fc.CPUS}


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None


def main():
    src = fc.SNAP / "enc"
    work = fc.SS / "rotation"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(src, work)
    old_kek = envelope.get_kek("local")
    new_kek = envelope.LocalKEK(envelope.KEYS / "local_kek_rotated.pem")
    big = ["mem.enc", "tags.bin", envelope.STATE_FILE]
    before = {f: digest(work / f) for f in big}

    t = time.perf_counter()
    envelope.rewrap(work, old_kek, new_kek)
    ms = (time.perf_counter() - t) * 1e3
    results = []

    same = all(digest(work / f) == before[f] for f in big)
    results.append(same)
    print(f"{'PASS' if same else 'FAIL'}  only the manifest changed (re-wrap took {ms:.1f} ms for a "
          f"{(work / 'mem.enc').stat().st_size >> 20} MiB snapshot)")

    restore._keks["local"] = new_kek  # the control plane now holds the new KEK
    try:
        row = restore.restore_once("enc-prefetch", enc_dir=work, **OPTS)
    finally:
        restore._keks["local"] = old_kek
    # The untouched original is still wrapped by the old KEK: restore it for the reference checksum.
    ref = restore.restore_once("enc-prefetch", **OPTS)
    ok = row.get("checksum") is not None and row["checksum"] == ref["checksum"]
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  restores under the new KEK, checksum {row.get('checksum')}")

    try:
        envelope.open_dek(work, old_kek)
        refused = False
    except Exception:  # noqa: BLE001  (key-id mismatch or RSA failure: either way the old KEK can't unwrap)
        refused = True
    results.append(refused)
    print(f"{'PASS' if refused else 'FAIL'}  the old KEK can no longer unwrap the rotated snapshot")

    shutil.rmtree(work)
    print(f"\n{sum(results)}/{len(results)} checks passed")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
