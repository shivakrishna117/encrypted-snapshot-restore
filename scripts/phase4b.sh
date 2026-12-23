#!/usr/bin/env bash
# One unattended Azure session for Phase 4b: create VM -> setup -> run -> pull -> delete (trap).
set -uo pipefail
VMSH="$(cd "$(dirname "$0")" && pwd)/azure_vm.sh"
trap 'echo "== cleanup"; bash "$VMSH" pull; bash "$VMSH" delete' EXIT
bash "$VMSH" create || exit 1
bash "$VMSH" setup || exit 1
bash "$VMSH" ssh "bash scripts/phase4b_vm.sh 2>&1 | tee results/phase4b_vm.log"
