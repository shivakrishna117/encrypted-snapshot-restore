#!/usr/bin/env bash
# Phase 3: rebuild the snapshots with the guest agent, then run the gate tests and security experiments.
# Usage: bash scripts/phase3.sh [clones] [kek]     (default 20 clones per gate level, local KEK)
set -euo pipefail
CLONES=${1:-20}
KEK=${2:-local}
PY="bash $(dirname "$0")/py.sh"
SS=$HOME/fc/ss

echo "== base snapshot (agent, sealed) =="
$PY make_snapshot.py --kek "$KEK"
$PY restore.py record
echo "== gate tests =="
$PY gate_tests.py
echo "== phase 1-2 regression: tamper + security tests =="
$PY security_tests.py --kek "$KEK"
echo "== clone snapshot + duplicate experiment ($CLONES clones per level) =="
$PY make_snapshot.py --out "$SS/clone" --ws-mb 8 --name clone --kek local
$PY ../experiments/clone_dups.py --clones "$CLONES"
echo "== secret scanner =="
$PY make_snapshot.py --out "$SS/sec_baked" --ws-mb 8 --name sec_baked --kek local --plant 100 --no-seal
$PY make_snapshot.py --out "$SS/sec_wiped" --ws-mb 8 --name sec_wiped --kek local --plant 100
$PY ../experiments/secret_scan.py "$SS/sec_baked" "$SS/sec_wiped"
