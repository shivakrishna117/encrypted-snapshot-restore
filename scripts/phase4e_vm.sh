#!/usr/bin/env bash
# Phase 4e (14 Nov) on the Azure VM: second half of phase4d_vm.sh (tails and the 2 GiB sweep ran in part 1).
# Phase 4d: the parts of the proposal's evaluation plan that were still missing.
#   - tail latencies: 100 restores per mode (p95 / p99)
#   - memory sweep extended to 2 GiB
#   - concurrent cold starts, N = 1..50 clones of one snapshot at once
#   - baselines without snapshots: fresh microVM boot, Docker cold start, warm container
#   - clone uniqueness incl. uuid4 (1,000 clones), secret scanner incl. an entropy scanner
set -euo pipefail
export SS_AZ_CRED=msi SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="bash $HERE/py.sh"
R=../results
SS=$HOME/fc/ss
echo "== $(date -u +%FT%TZ) function rootfs + docker"
sudo bash "$HERE/build_fn_rootfs.sh" "$HOME" | tail -1
sudo apt-get install -y -qq docker.io > /dev/null && sudo chmod 666 /var/run/docker.sock && docker --version
echo "== concurrent cold starts"
$PY ../experiments/concurrency.py --build --kek azure --reps 3 --tag azure
echo "== baselines without snapshots"
$PY ../experiments/baselines.py --reps 10 --tag azure || echo "BASELINES_FAILED"
echo "== clone uniqueness (1,000 clones, incl. uuid4) and secret scanner (incl. entropy)"
$PY make_snapshot.py --out "$SS/clone" --ws-mb 8 --name clone --kek local | tail -1
$PY ../experiments/clone_dups.py --clones 1000 --tag azure | tail -4
$PY make_snapshot.py --out "$SS/sec_baked" --ws-mb 8 --name sec_baked --kek local --plant 100 --no-seal | tail -1
$PY make_snapshot.py --out "$SS/sec_wiped" --ws-mb 8 --name sec_wiped --kek local --plant 100 | tail -1
$PY ../experiments/secret_scan.py "$SS/sec_baked" "$SS/sec_wiped" --tag azure
echo "== $(date -u +%FT%TZ) PHASE4E_DONE"
