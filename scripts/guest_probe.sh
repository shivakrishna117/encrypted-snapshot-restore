#!/usr/bin/env bash
# Boot a microVM with a vsock device and report guest features SecureSnap relies on.
set -euo pipefail

FC_DIR="${FC_DIR:-$HOME/fc}"
RUN_DIR="${RUN_DIR:-$HOME/fc/probe}"
rm -rf "$RUN_DIR"; mkdir -p "$RUN_DIR"
SOCK="$RUN_DIR/fc.sock"; LOG="$RUN_DIR/console.log"; IN="$RUN_DIR/console.in"

api() {
    curl -fsS --unix-socket "$SOCK" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "$3"
}
PID=""
cleanup() { exec 3>&- 2>/dev/null || true; [ -n "$PID" ] && kill "$PID" 2>/dev/null || true; }
trap cleanup EXIT

cp "$FC_DIR/rootfs.ext4" "$RUN_DIR/rootfs.ext4"
mkfifo "$IN"
"$FC_DIR/firecracker" --api-sock "$SOCK" < "$IN" > "$LOG" 2>&1 &
PID=$!
exec 3> "$IN"
for _ in $(seq 300); do [ -S "$SOCK" ] && break; sleep 0.01; done

api PUT /boot-source "{\"kernel_image_path\":\"$FC_DIR/vmlinux\",\"boot_args\":\"console=ttyS0 reboot=k panic=1 pci=off\"}"
api PUT /drives/rootfs "{\"drive_id\":\"rootfs\",\"path_on_host\":\"$RUN_DIR/rootfs.ext4\",\"is_root_device\":true,\"is_read_only\":false}"
api PUT /machine-config '{"vcpu_count":1,"mem_size_mib":256}'
api PUT /vsock "{\"guest_cid\":3,\"uds_path\":\"$RUN_DIR/v.sock\"}"
api PUT /actions '{"action_type":"InstanceStart"}'

for _ in $(seq 3000); do grep -q "root@" "$LOG" && break; sleep 0.01; done

run() {  # run "<guest command>": print output between markers
    local id=$RANDOM
    printf 'echo BEGIN%s; %s 2>&1; echo END%s\n' "$id" "$1" "$id" >&3
    for _ in $(seq 500); do grep -q "^END$id" "$LOG" && break; sleep 0.01; done
    sed -n "/^BEGIN$id/,/^END$id/p" "$LOG" | sed '1d;$d' | tr -d '\r'
}

run 'true' > /dev/null   # settle the console
echo "vsock device:   $(run 'ls -l /dev/vsock; dmesg | grep -i -m3 vsock')"
echo "vmgenid:        $(run 'dmesg | grep -i -m3 -E "genid|vm gen"; ls /sys/bus/acpi/devices/ | grep -i -E "VMGENCTR|QEMUVGID" ; cat /proc/cmdline')"
echo "acpi:           $(run 'dmesg | grep -m2 -i "ACPI:" ')"
echo "python3:        $(run 'python3 --version')"
echo "python vsock:   $(run "python3 -c 'import socket; print(hasattr(socket, \"AF_VSOCK\"))'")"