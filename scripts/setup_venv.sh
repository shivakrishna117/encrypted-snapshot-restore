#!/usr/bin/env bash
# Python venv for the control plane (Key Vault SDK). Uses the system `cryptography` package.
set -euo pipefail
python3 -m venv --system-site-packages "$HOME/ss-venv"
"$HOME/ss-venv/bin/pip" install -q azure-identity azure-keyvault-keys
"$HOME/ss-venv/bin/python" - <<'EOF'
import azure.identity, azure.keyvault.keys, cryptography
print("venv ok, cryptography", cryptography.__version__)
EOF
