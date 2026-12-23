#!/usr/bin/env bash
# Laptop smoke test of phase4d_vm.sh with tiny sizes (local KEK, tag smoke). Run regress.sh first.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
py() { bash "$HERE/py.sh" "$@"; }
R=../results
SS=$HOME/fc/ss
py restore.py run --reps 3 --dek-cache --modes file enc-prefetch --out $R/restore_smoke_tail.csv | tail -3
py ../experiments/concurrency.py --build --ns 1 4 --reps 1 --tag smoke
py ../experiments/baselines.py --reps 2 --skip-docker --tag smoke
py make_snapshot.py --out "$SS/clone" --ws-mb 8 --name clone --kek local | tail -1
py ../experiments/clone_dups.py --clones 3 --tag smoke | tail -4
py make_snapshot.py --out "$SS/sec_baked" --ws-mb 8 --name sec_baked --kek local --plant 100 --no-seal | tail -1
py make_snapshot.py --out "$SS/sec_wiped" --ws-mb 8 --name sec_wiped --kek local --plant 100 | tail -1
py ../experiments/secret_scan.py "$SS/sec_baked" "$SS/sec_wiped" --tag smoke
py ../experiments/sweep.py --reps 1 --only big --tag smoke_big | tail -2
echo SMOKE4D_DONE
