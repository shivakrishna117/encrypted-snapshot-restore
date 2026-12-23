#!/usr/bin/env bash
# Phase 4 sweeps on the Azure VM: WS size and guest memory size, all modes, 10 reps.
# Run via: azure_vm.sh ssh "nohup bash scripts/phase4_sweep_vm.sh > results/sweep_vm.log 2>&1 &"
set -euo pipefail
export SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
echo "== $(date -u +%FT%TZ) sweep"
bash "$HERE/py.sh" ../experiments/sweep.py --reps "${REPS:-10}" --tag azure
echo "== $(date -u +%FT%TZ) SWEEP_DONE"
