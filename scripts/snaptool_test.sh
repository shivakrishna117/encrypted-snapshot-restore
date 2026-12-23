#!/usr/bin/env bash
# Round-trip check for snaptool: encrypt -> verify -> decrypt == original,
# then flip one ciphertext byte and one tag byte and expect both to be caught.
set -euo pipefail
T="$HOME/ss-target/release/snaptool"
MEM="${1:-$HOME/fc/run/vm.mem}"
OUT="$HOME/fc/ss/selftest"
rm -rf "$OUT"; mkdir -p "$OUT"

"$T" encrypt "$MEM" "$OUT/enc"
"$T" verify "$OUT/enc"
"$T" decrypt "$OUT/enc" "$OUT/roundtrip.mem"
cmp "$MEM" "$OUT/roundtrip.mem" && echo "PASS: decrypt(encrypt(mem)) == mem"

# Flip one byte inside page 1000's ciphertext.
cp -r "$OUT/enc" "$OUT/tampered"
printf '\xff' | dd of="$OUT/tampered/mem.enc" bs=1 seek=$((1000 * 4096 + 17)) conv=notrunc status=none
if "$T" verify "$OUT/tampered"; then echo "FAIL: ciphertext tamper not detected"; exit 1; fi
echo "PASS: ciphertext tamper detected"

# Flip one byte of a tag: the Merkle root check must reject the snapshot before any page is used.
cp -r "$OUT/enc/." "$OUT/tampered/"
printf '\x00' | dd of="$OUT/tampered/tags.bin" bs=1 seek=$((5 * 16)) conv=notrunc status=none
if "$T" verify "$OUT/tampered" 2>&1; then echo "FAIL: tag tamper not detected"; exit 1; fi
echo "PASS: tag tamper detected"
rm -rf "$OUT"
