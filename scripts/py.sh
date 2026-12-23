#!/usr/bin/env bash
# Run a harness script with the project venv: bash scripts/py.sh restore.py run --reps 10
# (avoids PowerShell -> wsl quoting problems with variables and inline Python)
set -euo pipefail
cd "$(dirname "$0")/../harness"
exec "$HOME/ss-venv/bin/python" "$@"
