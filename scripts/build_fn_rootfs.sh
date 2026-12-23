#!/usr/bin/env bash
# Builds ~/fc/rootfs-fn.ext4: the CI rootfs plus numpy, Pillow and scikit-learn for the guest's Python 3.12,
# so the realistic workloads (agent/functions.py) can run. Wheels are fetched on the host for the guest's
# platform (cp312, manylinux x86_64) and copied in through a loop mount, which needs root.
#   WSL:      wsl -d Ubuntu -u root -- bash build_fn_rootfs.sh /home/shiva
#   Azure VM: sudo bash build_fn_rootfs.sh /home/azureuser
set -euo pipefail
UHOME=${1:?usage: build_fn_rootfs.sh <user home>}
SRC=$UHOME/fc/rootfs.ext4
DST=$UHOME/fc/rootfs-fn.ext4
STAGE=$UHOME/fc/ss/pystage
MNT=$UHOME/fc/ss/mnt
OWNER=$(stat -c %u:%g "$SRC")

rm -rf "$STAGE"
"$UHOME/ss-venv/bin/pip" install -q --target "$STAGE" --python-version 3.12 --implementation cp \
    --platform manylinux_2_28_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux2014_x86_64 \
    --only-binary=:all: numpy pillow scikit-learn
rm -rf "$STAGE/bin"
echo "staged $(du -sh "$STAGE" | cut -f1) of packages"

cp "$SRC" "$DST"
mkdir -p "$MNT"
mount -o loop "$DST" "$MNT"
trap 'umount "$MNT" 2>/dev/null || true' EXIT
mkdir -p "$MNT/usr/local/lib/python3.12/dist-packages"
cp -r "$STAGE"/. "$MNT/usr/local/lib/python3.12/dist-packages/"
df -h "$MNT" | tail -1
umount "$MNT"
trap - EXIT
chown "$OWNER" "$DST"
rm -rf "$STAGE"
echo "wrote $DST"
