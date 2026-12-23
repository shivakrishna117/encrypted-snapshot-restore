#!/usr/bin/env bash
# Unattended Azure session: create VM -> setup -> final run -> pull -> delete (trap).
set -uo pipefail
VMSH="$(cd "$(dirname "$0")" && pwd)/azure_vm.sh"
trap 'echo "== cleanup"; bash "$VMSH" pull; bash "$VMSH" delete' EXIT
bash "$VMSH" create || exit 1
bash "$VMSH" setup || exit 1
bash "$VMSH" ssh "bash scripts/phase4_final_vm.sh 2>&1 | tee results/phase4_final_vm.log"
