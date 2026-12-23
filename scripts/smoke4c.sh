#!/usr/bin/env bash
# Laptop smoke test of everything phase4c_vm.sh runs, with 2 repetitions (local KEK). Tag: smoke.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
py() { bash "$HERE/py.sh" "$@"; }
R=../results
py restore.py record --gate full | cut -c1-60
py restore.py run --reps 2 --dek-cache --modes file plain-prefetch enc-prefetch --gate full --out $R/restore_smoke_gate.csv | tail -4
py restore.py run --reps 2 --dek-cache --no-spin --modes file plain-prefetch enc-prefetch --out $R/restore_smoke_nospin.csv | tail -4
py restore.py run --reps 2 --dek-cache --cold --out $R/restore_smoke_cold.csv | tail -8
py restore.py run --reps 2 --dek-cache --out $R/restore_smoke_t1.csv | tail -8
py ../experiments/coldstart.py --reps 2 --tag smoke
py ../experiments/workloads.py --reps 2 --fns json --tag smoke
py ../experiments/sweep.py --reps 2 --only ws --tag smoke
py ../experiments/sweep_summary.py $R/sweep_smoke.csv | tail -8
py ../plots/make_plots.py --tag smoke | tail -12
echo SMOKE_DONE
