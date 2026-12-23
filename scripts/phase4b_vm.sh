#!/usr/bin/env bash
# Phase 4b on the Azure VM: realistic functions + working-set drift, and the end-to-end cold-start
# breakdown with Key Vault (managed identity) with and without the DEK cache.
set -euo pipefail
export SS_AZ_CRED=msi SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "== $(date -u +%FT%TZ) function rootfs"
sudo bash "$HERE/build_fn_rootfs.sh" "$HOME"
echo "== workloads"
bash "$HERE/py.sh" ../experiments/workloads.py --reps "${REPS:-10}" --tag azure
echo "== cold start breakdown (Key Vault)"
bash "$HERE/py.sh" ../experiments/coldstart.py --reps "${REPS:-10}" --kek azure --tag azure
echo "== $(date -u +%FT%TZ) PHASE4B_DONE"
