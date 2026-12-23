#!/usr/bin/env bash
# One-time host setup for SecureSnap (run as root on WSL2 or an Azure/Baadal VM).
#   sudo bash host_setup.sh <username>
set -euo pipefail

USER_NAME="${1:?usage: host_setup.sh <username>}"
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq build-essential pkg-config libssl-dev libseccomp-dev \
    libclang-dev clang cmake git curl squashfs-tools e2fsprogs \
    python3-venv python3-pip socat > /dev/null

# KVM and userfaultfd access without root
usermod -aG kvm "$USER_NAME"
echo 'vm.unprivileged_userfaultfd = 1' > /etc/sysctl.d/99-uffd.conf
sysctl -q -w vm.unprivileged_userfaultfd=1
echo 'KERNEL=="userfaultfd", GROUP="kvm", MODE="0660"' > /etc/udev/rules.d/99-userfaultfd.rules
if [ -e /dev/userfaultfd ]; then
    chown root:kvm /dev/userfaultfd
    chmod 660 /dev/userfaultfd
fi

echo "Host setup done. Log out and back in for the kvm group to apply."
echo "Rust (as $USER_NAME): curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal"
