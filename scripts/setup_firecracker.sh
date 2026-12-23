#!/usr/bin/env bash
# Download Firecracker, a CI guest kernel and an Ubuntu rootfs into $FC_DIR.
# Based on the Firecracker getting-started guide. Pin versions with FC_VERSION=v1.17.0 CI_VERSION=v1.15
# (what the laptop uses); by default the newest of each is taken.
set -euo pipefail

FC_DIR="${FC_DIR:-$HOME/fc}"
ARCH="$(uname -m)"
RELEASE_URL="https://github.com/firecracker-microvm/firecracker/releases"
S3="https://s3.amazonaws.com/spec.ccfc.min"

mkdir -p "$FC_DIR"
cd "$FC_DIR"

# Firecracker binary
LATEST=${FC_VERSION:-}
[ -n "$LATEST" ] || LATEST=$(basename "$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$RELEASE_URL/latest")")
echo "Firecracker release: $LATEST"
if [ ! -x firecracker ]; then
    curl -fsSL "$RELEASE_URL/download/$LATEST/firecracker-$LATEST-$ARCH.tgz" | tar -xz
    mv "release-$LATEST-$ARCH/firecracker-$LATEST-$ARCH" firecracker
    mv "release-$LATEST-$ARCH/jailer-$LATEST-$ARCH" jailer
    rm -rf "release-$LATEST-$ARCH"
fi
./firecracker --version | head -1

# Guest kernel and rootfs from the Firecracker CI bucket. The bucket can lag
# behind releases, so use the newest plain vX.Y prefix that exists.
CI_VERSION=${CI_VERSION:-}
[ -n "$CI_VERSION" ] || CI_VERSION=$(curl -fsSL "http://spec.ccfc.min.s3.amazonaws.com/?prefix=firecracker-ci/&delimiter=/&list-type=2" \
    | grep -oP '(?<=<Prefix>firecracker-ci/)v[0-9]+\.[0-9]+(?=/</Prefix>)' | sort -V | tail -1)
echo "CI artifacts version: $CI_VERSION"
list() {
    curl -fsSL "http://spec.ccfc.min.s3.amazonaws.com/?prefix=firecracker-ci/$CI_VERSION/$ARCH/$1&list-type=2"
}

KERNEL_KEY=$(list vmlinux- | grep -oP "(?<=<Key>)(firecracker-ci/$CI_VERSION/$ARCH/vmlinux-[0-9]+\.[0-9]+\.[0-9]{1,3})(?=</Key>)" | sort -V | tail -1)
if [ ! -f vmlinux ]; then
    echo "Kernel: $KERNEL_KEY"
    curl -fsSL -o vmlinux "$S3/$KERNEL_KEY"
fi

UBUNTU_KEY=$(list ubuntu- | grep -oP "(?<=<Key>)(firecracker-ci/$CI_VERSION/$ARCH/ubuntu-[0-9]+\.[0-9]+\.squashfs)(?=</Key>)" | sort -V | tail -1)
if [ ! -f rootfs.ext4 ]; then
    echo "Rootfs: $UBUNTU_KEY"
    curl -fsSL -o ubuntu.squashfs "$S3/$UBUNTU_KEY"
    rm -rf squashfs-root
    unsquashfs -q ubuntu.squashfs

    # SSH key so the host can log into the guest
    [ -f id_rsa ] || ssh-keygen -q -f id_rsa -N ""
    mkdir -p squashfs-root/root/.ssh
    cp id_rsa.pub squashfs-root/root/.ssh/authorized_keys

    truncate -s 1G rootfs.ext4
    mkfs.ext4 -q -d squashfs-root -F rootfs.ext4
    rm -rf squashfs-root ubuntu.squashfs
fi

ls -lh "$FC_DIR"
