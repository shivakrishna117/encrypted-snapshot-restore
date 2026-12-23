#!/usr/bin/env bash
# Phase 4 headline run on the Azure VM (D4s_v4, 4 vCPUs). Run via: bash azure_vm.sh ssh bash scripts/phase4_vm.sh
# Key Vault through the VM's managed identity (same region: the latency the deck should quote).
# Pinning: Firecracker on CPU 1, handler on CPU 2 (single-threaded); multi-threaded handler on CPUs 1-3.
# All CSVs go to results/*_azure*.csv; pull them with azure_vm.sh pull.
set -euo pipefail
export SS_AZ_CRED=msi SS_CPUS=1/2
HERE="$(cd "$(dirname "$0")" && pwd)"
PY="bash $HERE/py.sh"
R=../results
SS=$HOME/fc/ss
REPS=${REPS:-10}
CLONES=${CLONES:-1000}

echo "== $(date -u +%FT%TZ) Key Vault latency (in-region, managed identity)"
(cd "$HERE/../keys" && "$HOME/ss-venv/bin/python" kv_latency.py --n 50 --backend azure --tag vm)

echo "== base snapshot sealed under the Key Vault KEK"
$PY make_snapshot.py --kek azure
$PY restore.py record
echo "== correctness: gate tests, security tests (7 attacks)"
$PY gate_tests.py
$PY security_tests.py --kek azure

echo "== restore modes, 1 handler thread"
$PY restore.py run --reps "$REPS" --out $R/restore_azure_t1.csv | tail -8
echo "== encrypted modes, 3 handler threads"
$PY restore.py run --reps "$REPS" --modes enc-eager enc-prefetch --threads 3 --cpus 0/1-3 \
    --out $R/restore_azure_t3.csv | tail -4
echo "== with the full reseed gate"
$PY restore.py run --reps "$REPS" --modes file enc-prefetch --gate full --out $R/restore_azure_gate.csv | tail -4

echo "== A3 clone duplicates ($CLONES per level)"
$PY make_snapshot.py --out "$SS/clone" --ws-mb 8 --name clone --kek local > /dev/null
$PY ../experiments/clone_dups.py --clones "$CLONES" --tag azure | grep -v clones
echo "== A1 secret scanner"
$PY make_snapshot.py --out "$SS/sec_baked" --ws-mb 8 --name sec_baked --kek local --plant 100 --no-seal > /dev/null
$PY make_snapshot.py --out "$SS/sec_wiped" --ws-mb 8 --name sec_wiped --kek local --plant 100 > /dev/null
$PY ../experiments/secret_scan.py "$SS/sec_baked" "$SS/sec_wiped" --tag azure
echo "== A2 fault injection (10k, offline)"
bash "$HERE/fault_campaign.sh" 10000 azure
echo "== $(date -u +%FT%TZ) done"
