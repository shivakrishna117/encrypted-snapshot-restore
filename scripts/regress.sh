#!/usr/bin/env bash
# Regression after a format/handler change: unit tests, offline format checks, fresh base snapshot,
# gate tests, the 7 attack tests, restore modes once. Usage: bash regress.sh [kek]
set -euo pipefail
KEK=${1:-local}
HERE="$(cd "$(dirname "$0")" && pwd)"
bash "$HERE/build.sh" 2>&1 | grep -E '^error|test result: ok. [1-9]|FAILED' || true
bash "$HERE/snaptool_test.sh" 2>&1 | tail -4
bash "$HERE/py.sh" make_snapshot.py --kek "$KEK" | tail -1
bash "$HERE/py.sh" restore.py record | cut -c1-80
bash "$HERE/py.sh" gate_tests.py | tail -1
bash "$HERE/py.sh" security_tests.py --kek "$KEK" | tail -1
bash "$HERE/py.sh" restore.py run --reps 1 --out ../results/regress_tmp.csv | tail -7
rm -f "$HERE/../results/regress_tmp.csv"
