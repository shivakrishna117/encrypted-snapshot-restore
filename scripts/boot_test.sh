#!/usr/bin/env bash
# Boot a microVM, run a command over the serial console, then snapshot/restore it.
# Prints boot time and restore time.
set -euo pipefail

FC_DIR="${FC_DIR:-$HOME/fc}"
RUN_DIR="${RUN_DIR:-$HOME/fc/run}"
MEM_MIB="${MEM_MIB:-256}"
cd "$FC_DIR"

rm -rf "$RUN_DIR"
mkdir -p "$RUN_DIR"
SOCK="$RUN_DIR/fc.sock"

api() {  # api METHOD PATH JSON
    curl -fsS --unix-socket "$SOCK" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "$3"
}

wait_sock() {
    for _ in $(seq 200); do [ -S "$1" ] && return 0; sleep 0.01; done
    echo "socket $1 never appeared" >&2; return 1
}

# bash's own clock; `date +%s%3N` is unreliable with uutils coreutils (Ubuntu 25.10+)
now_ms() { local t=${EPOCHREALTIME/[.,]/}; echo $((t / 1000)); }

cleanup() { pkill -f "firecracker --api-sock $RUN_DIR" 2>/dev/null || true; }
trap cleanup EXIT

# --- 1. Fresh boot ---------------------------------------------------------
cp rootfs.ext4 "$RUN_DIR/rootfs.ext4"
./firecracker --api-sock "$SOCK" > "$RUN_DIR/boot.log" 2>&1 &
wait_sock "$SOCK"

api PUT /boot-source "{\"kernel_image_path\":\"$FC_DIR/vmlinux\",\"boot_args\":\"console=ttyS0 reboot=k panic=1 pci=off\"}"
api PUT /drives/rootfs "{\"drive_id\":\"rootfs\",\"path_on_host\":\"$RUN_DIR/rootfs.ext4\",\"is_root_device\":true,\"is_read_only\":false}"
api PUT /machine-config "{\"vcpu_count\":1,\"mem_size_mib\":$MEM_MIB}"

T0=$(now_ms)
api PUT /actions '{"action_type":"InstanceStart"}'
# Wait for the login prompt on the serial console
for _ in $(seq 3000); do
    grep -q "login:" "$RUN_DIR/boot.log" && break
    sleep 0.01
done
T1=$(now_ms)
grep -q "login:" "$RUN_DIR/boot.log" || { echo "Guest did not reach login prompt"; tail -30 "$RUN_DIR/boot.log"; exit 1; }
echo "Fresh boot to login prompt: $((T1 - T0)) ms"

# --- 2. Snapshot -----------------------------------------------------------
api PATCH /vm '{"state":"Paused"}'
T0=$(now_ms)
api PUT /snapshot/create "{\"snapshot_type\":\"Full\",\"snapshot_path\":\"$RUN_DIR/vm.snap\",\"mem_file_path\":\"$RUN_DIR/vm.mem\"}"
T1=$(now_ms)
echo "Snapshot create: $((T1 - T0)) ms ($(du -h "$RUN_DIR/vm.mem" | cut -f1) memory file)"
cleanup
sleep 0.2

# --- 3. Restore ------------------------------------------------------------
rm -f "$SOCK"
./firecracker --api-sock "$SOCK" > "$RUN_DIR/restore.log" 2>&1 &
wait_sock "$SOCK"
T0=$(now_ms)
api PUT /snapshot/load "{\"snapshot_path\":\"$RUN_DIR/vm.snap\",\"mem_backend\":{\"backend_type\":\"File\",\"backend_path\":\"$RUN_DIR/vm.mem\"},\"resume_vm\":true}"
T1=$(now_ms)
echo "Snapshot restore (File backend): $((T1 - T0)) ms"
api GET /vm/config '' > /dev/null && echo "Restored VM is responding to the API"
