#!/usr/bin/env bash
# Final Phase 4 performance run on the Azure VM with the fixed handler (format 2: 256-tag Merkle leaves,
# no whole-file pre-read for lazy/prefetch). Everything performance-related, so all deck numbers come
# from one code version and one VM. Clone duplicates, secret scan and KV latency are unaffected.
set -euo pipefail
export SS_AZ_CRED=msi SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="bash $HERE/py.sh"
R=../results
echo "== $(date -u +%FT%TZ) function rootfs"
sudo bash "$HERE/build_fn_rootfs.sh" "$HOME" | tail -1
echo "== base snapshot under the Key Vault KEK + correctness"
$PY make_snapshot.py --kek azure | tail -1
$PY restore.py record | cut -c1-60
$PY gate_tests.py | tail -1
$PY security_tests.py --kek azure | tail -1
echo "== restore modes"
$PY restore.py run --reps 10 --out $R/restore_azure_t1.csv | tail -7
$PY restore.py run --reps 10 --modes enc-eager enc-prefetch --threads 3 --cpus 0/1-3 --out $R/restore_azure_t3.csv | tail -3
$PY restore.py run --reps 10 --modes file enc-prefetch --gate full --out $R/restore_azure_gate.csv | tail -3
echo "== cold start breakdown"
$PY ../experiments/coldstart.py --reps 10 --kek azure --tag azure --with-prefix
echo "== workloads"
$PY ../experiments/workloads.py --reps 10 --tag azure
echo "== sweeps"
$PY ../experiments/sweep.py --reps 10 --tag azure
echo "== fault injection"
bash "$HERE/fault_campaign.sh" 10000 azure | tail -12
echo "== $(date -u +%FT%TZ) FINAL_DONE"
