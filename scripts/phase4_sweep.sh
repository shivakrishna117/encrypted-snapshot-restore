#!/usr/bin/env bash
# One unattended Azure session for the sweeps: create VM -> setup -> sweep -> pull -> delete.
# The delete runs on any exit (trap), so a failure cannot leave a VM billing.
set -uo pipefail
VMSH="$(cd "$(dirname "$0")" && pwd)/azure_vm.sh"
trap 'echo "== cleanup"; bash "$VMSH" pull; bash "$VMSH" delete' EXIT
bash "$VMSH" create || exit 1
bash "$VMSH" setup || exit 1
bash "$VMSH" ssh "bash scripts/phase4_sweep_vm.sh 2>&1 | tee results/sweep_vm.log"
