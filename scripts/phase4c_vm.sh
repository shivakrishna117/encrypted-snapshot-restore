#!/usr/bin/env bash
# Phase 4c (14 Nov) on the Azure VM: re-run of every performance experiment after the review fixes, so
# all deck numbers again come from one code version and one VM. What changed since phase4_final_vm.sh:
#   - end-to-end timing is the headline (e2e_ms: restore requested -> done), not "from snapshot load"
#   - plain-prefetch control mode (unencrypted prefetch) in every experiment
#   - prefetch decrypts through a 2 MiB staging buffer (no working-set-sized buffer at startup)
#   - VM state file sealed (state.enc), Merkle hashing via ring
#   - new runs: handler without busy-polling, cold page cache, working set recorded with the gate
set -euo pipefail
export SS_AZ_CRED=msi SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="bash $HERE/py.sh"
R=../results
echo "== $(date -u +%FT%TZ) function rootfs"
sudo bash "$HERE/build_fn_rootfs.sh" "$HOME" | tail -1
echo "== base snapshot under the Key Vault KEK + correctness"
$PY make_snapshot.py --kek azure | tail -1
$PY restore.py record --gate full | cut -c1-60   # before the tests: gate_tests restores in enc-prefetch
$PY gate_tests.py | tail -1
$PY security_tests.py --kek azure | tail -1
echo "== restore modes (DEK cached by the control plane; Key Vault cost is measured in the cold-start run)"
$PY restore.py run --reps 10 --dek-cache --out $R/restore_azure_t1.csv | tail -8
echo "== 3 handler threads"
$PY restore.py run --reps 10 --dek-cache --modes plain-prefetch enc-eager enc-prefetch --threads 3 --cpus 0/1-3 --out $R/restore_azure_t3.csv | tail -4
echo "== full reseed gate"
$PY restore.py run --reps 10 --dek-cache --modes file plain-prefetch enc-prefetch --gate full --out $R/restore_azure_gate.csv | tail -4
echo "== handler sleeping in poll() instead of busy-polling"
$PY restore.py run --reps 10 --dek-cache --no-spin --out $R/restore_azure_nospin.csv | tail -8
echo "== cold start breakdown"
$PY ../experiments/coldstart.py --reps 10 --kek azure --tag azure
echo "== workloads"
$PY ../experiments/workloads.py --reps 10 --tag azure
echo "== sweeps"
$PY ../experiments/sweep.py --reps 10 --tag azure
$PY ../experiments/sweep_summary.py $R/sweep_azure.csv
echo "== fault injection"
bash "$HERE/fault_campaign.sh" 10000 azure | tail -12
echo "== cold page cache (snapshot files evicted before every restore)"
timeout 2400 $PY restore.py run --reps 5 --dek-cache --cold --out $R/restore_azure_cold.csv | tail -8 || echo "COLD_RUN_FAILED"
echo "== $(date -u +%FT%TZ) PHASE4C_DONE"
