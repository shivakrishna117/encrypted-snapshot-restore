#!/usr/bin/env bash
# Compare lazy-fault latency under different handler/vCPU placements (plain-lazy, one restore each).
# CPUs 0-7 are P-cores on the laptop's Core Ultra 9 275HX under WSL (check lscpu if this changes).
set -uo pipefail
cd "$(dirname "$0")/../harness"
run() { echo "== $*"; python3 restore.py once --modes plain-lazy "$@" | grep -oE "'(first_resp_ms|touch_ms|fault_us_avg)': [0-9.]+" | tr '\n' ' '; echo; }
run --cpus none --no-spin
run --cpus none
run --cpus 2/2 --no-spin
run --cpus 2/4 --no-spin
run --cpus 2/4
