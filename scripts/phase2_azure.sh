#!/usr/bin/env bash
# Finish Phase 2 on Azure after `az login`: create the Key Vault resources, measure wrap/unwrap
# latency, re-seal the benchmark snapshot under the Key Vault KEK, rerun the security tests and the
# benchmark. Safe to rerun.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
bash "$HERE/azure_kv_setup.sh"
cd "$HERE/../keys" && "$HOME/ss-venv/bin/python" kv_latency.py --n 50 --backend azure
cd "$HERE"
bash py.sh security_tests.py --kek azure       # leaves ~/fc/ss/base/enc sealed under the Azure KEK
bash py.sh restore.py run --reps 10 --modes enc-eager enc-lazy enc-prefetch \
    --out ../results/restore_laptop_kv.csv > /dev/null
bash py.sh summarize.py ../results/restore_laptop_kv.csv unwrap_ms first_resp_ms total_ms
