#!/usr/bin/env bash
# Unattended Azure session for phase4d_vm.sh: create VM -> setup -> run -> pull -> delete.
# The pull + delete run on any exit (trap), so a failure cannot leave a VM billing.
set -uo pipefail
VMSH="$(cd "$(dirname "$0")" && pwd)/azure_vm.sh"
trap 'echo "== cleanup"; bash "$VMSH" pull; bash "$VMSH" delete' EXIT
bash "$VMSH" create || exit 1
bash "$VMSH" setup || exit 1
bash "$VMSH" ssh "bash scripts/phase4d_vm.sh 2>&1 | tee results/phase4d_vm.log"
