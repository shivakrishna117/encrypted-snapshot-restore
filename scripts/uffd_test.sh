#!/usr/bin/env bash
# Restore the snapshot made by boot_test.sh through a userfaultfd page-fault
# handler (lazy restore), then prove the guest is alive by sending a newline to
# its serial console and waiting for a fresh login prompt.
set -euo pipefail

FC_DIR="${FC_DIR:-$HOME/fc}"
RUN_DIR="${RUN_DIR:-$HOME/fc/run}"
HANDLER="${HANDLER:-$HOME/firecracker/build/cargo_target/release/examples/uffd_on_demand_handler}"
BACKEND="${1:-Uffd}"   # Uffd or File

[ -f "$RUN_DIR/vm.snap" ] || { echo "Run boot_test.sh first"; exit 1; }

SOCK="$RUN_DIR/restore.sock"
UFFD_SOCK="$RUN_DIR/uffd.sock"
CONSOLE_IN="$RUN_DIR/console.in"
LOG="$RUN_DIR/uffd-restore.log"
rm -f "$SOCK" "$UFFD_SOCK" "$CONSOLE_IN" "$LOG"

now_ms() { local t=${EPOCHREALTIME/[.,]/}; echo $((t / 1000)); }
api() {  # prints Firecracker's error body on failure
    local out code
    out=$(curl -sS --unix-socket "$SOCK" -X "$1" "http://localhost$2" \
        -H 'Content-Type: application/json' -d "$3" -w '\n%{http_code}')
    code=${out##*$'\n'}
    [[ $code == 2* ]] || { echo "API $1 $2 -> $code: ${out%$'\n'*}" >&2; return 1; }
}
wait_sock() {
    for _ in $(seq 300); do [ -S "$1" ] && return 0; sleep 0.01; done
    echo "socket $1 never appeared" >&2; return 1
}

PIDS=()
cleanup() { exec 3>&- 2>/dev/null || true; kill "${PIDS[@]}" 2>/dev/null || true; }
trap cleanup EXIT

if [ "$BACKEND" = Uffd ]; then
    "$HANDLER" "$UFFD_SOCK" "$RUN_DIR/vm.mem" > "$RUN_DIR/handler.log" 2>&1 &
    PIDS+=($!)
    wait_sock "$UFFD_SOCK"
    BACKEND_PATH="$UFFD_SOCK"
else
    BACKEND_PATH="$RUN_DIR/vm.mem"
fi

# Firecracker's serial console reads stdin; feed it from a FIFO we control.
mkfifo "$CONSOLE_IN"
"$FC_DIR/firecracker" --api-sock "$SOCK" < "$CONSOLE_IN" > "$LOG" 2>&1 &
PIDS+=($!)
exec 3> "$CONSOLE_IN"
wait_sock "$SOCK"

T0=$(now_ms)
api PUT /snapshot/load "{\"snapshot_path\":\"$RUN_DIR/vm.snap\",\"mem_backend\":{\"backend_type\":\"$BACKEND\",\"backend_path\":\"$BACKEND_PATH\"},\"resume_vm\":true}"
T1=$(now_ms)
echo "[$BACKEND] snapshot/load returned in $((T1 - T0)) ms"

# The CI rootfs auto-logs root in on the serial console, so run a command and
# wait for its output. The marker is built by the guest shell so the echoed
# input line alone does not match.
TOKEN=$RANDOM$RANDOM
printf 'echo ALIVE_$((%s+1))\n' "$TOKEN" >&3
MARK="ALIVE_$((TOKEN + 1))"
for _ in $(seq 500); do
    grep -q "$MARK" "$LOG" && break
    sleep 0.01
done
T2=$(now_ms)
if grep -q "$MARK" "$LOG"; then
    echo "[$BACKEND] guest answered on serial console $((T2 - T0)) ms after load: ALIVE"
else
    echo "[$BACKEND] guest did not answer"; tail -20 "$LOG"; tail -20 "$RUN_DIR/handler.log" 2>/dev/null; exit 1
fi
