#!/usr/bin/env bash
# Runs on the Azure VM (as azureuser), called by azure_vm.sh setup. Idempotent.
# Same toolchain as the laptop, pinned to the same Firecracker (v1.17.0) and CI kernel/rootfs (v1.15).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
sudo bash "$HERE/host_setup.sh" "$USER" > /dev/null
sudo apt-get install -y -qq python3-cryptography > /dev/null
[ -f "$HOME/.cargo/env" ] || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal -q
FC_VERSION=v1.17.0 CI_VERSION=v1.15 bash "$HERE/setup_firecracker.sh" > /dev/null
bash "$HERE/setup_venv.sh"
bash "$HERE/build.sh" 2>&1 | tail -3
echo "== host"
lscpu | grep -E 'Model name|^CPU\(s\)'
ls -l /dev/kvm /dev/userfaultfd
"$HOME/fc/firecracker" --version | head -1
ls -lh "$HOME/fc"
