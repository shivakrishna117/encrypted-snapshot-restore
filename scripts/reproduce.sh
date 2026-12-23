#!/usr/bin/env bash
# One-command reproduction (proposal deliverable): every result, from scratch.
#   bash scripts/reproduce.sh            laptop checks + all Azure sessions + plots
#   bash scripts/reproduce.sh --laptop   laptop only (no Azure, no cost): build, tests, smoke runs, plots
# Azure part: two unattended sessions on a fresh D4s_v4 each (create -> run -> pull -> delete, delete on any
# exit), ~1.5 h and ~$0.40 in total. Needs `az login --use-device-code` first and the Key Vault from
# scripts/azure_kv_setup.sh. Results land in ../results, graphs in ../plots/out.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
py() { bash "$HERE/py.sh" "$@"; }
echo "== build + offline format tests"
bash "$HERE/build.sh" 2>&1 | grep -E '^error|test result: ok. [1-9]|FAILED' || true
bash "$HERE/snaptool_test.sh" 2>&1 | tail -3
echo "== laptop regression: base snapshot, gate 5/5, attacks 8/8, key rotation 3/3, all modes once"
bash "$HERE/regress.sh" | tail -9
py rotation_test.py | tail -1
echo "== laptop clone uniqueness + secret scanner (20 clones), fault injection"
bash "$HERE/phase3.sh" 20 | tail -12
bash "$HERE/fault_campaign.sh" 10000 | tail -3
if [ "${1:-}" = "--laptop" ]; then
    bash "$HERE/smoke4c.sh" | tail -3
    py ../plots/make_plots.py --tag laptop | tail -3
    echo "== laptop reproduction done (official numbers need the Azure part)"
    exit 0
fi
echo "== Azure: performance experiments (phase 4c), then tails / 2 GiB / concurrency / baselines / clones (4d)"
bash "$HERE/phase4c.sh"
bash "$HERE/phase4d.sh"   # (phase4e.sh = the second half of 4d alone, used once after a crash)
echo "== graphs"
py ../plots/make_plots.py --tag azure | tail -3
bash "$HERE/azure_vm.sh" status
