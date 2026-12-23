#!/usr/bin/env bash
# Report which SecureSnap-relevant features the guest kernel and rootfs have.
FC_DIR="${FC_DIR:-$HOME/fc}"
cd "$FC_DIR"

echo "[guest kernel]"
for s in vmgenid virtio_vsock vsock_loopback; do
    printf '  %-16s %s matches\n' "$s" "$(strings vmlinux | grep -ci "$s")"
done

echo "[guest rootfs]"
for p in /usr/bin/python3 /usr/bin/openssl /usr/sbin/sshd /sbin/init /usr/bin/socat; do
    if debugfs -R "stat $p" rootfs.ext4 2>/dev/null | grep -q Inode; then
        echo "  $p present"
    else
        echo "  $p MISSING"
    fi
done
echo "  owner of /root: $(debugfs -R 'stat /root' rootfs.ext4 2>/dev/null | grep -oP 'User:\s+\d+' | head -1)"
