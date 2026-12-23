#!/usr/bin/env bash
# Phase 2 Azure resources (idempotent): resource group, Standard Key Vault (RBAC, no purge protection),
# one software RSA-2048 key used as the tenant KEK, Crypto Officer role for the signed-in user on
# this vault only, and budget alerts at $10/$20 on the resource group.
# Writes the vault URL and key name to ~/fc/ss/keys/kv.json.
set -euo pipefail
RG="${RG:-rg-snapshot-proj}"
LOC="${LOC:-eastasia}"
KEY="${KEY:-tenant-kek}"
CFG_DIR="$HOME/fc/ss/keys"
CFG="$CFG_DIR/kv.json"
mkdir -p "$CFG_DIR"

az group create -n "$RG" -l "$LOC" -o none
echo "resource group $RG ok"

KV=$(az keyvault list -g "$RG" --query '[0].name' -o tsv)
if [ -z "$KV" ]; then
    KV="kvsnap$(head -c3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    az keyvault create -n "$KV" -g "$RG" -l "$LOC" --sku standard \
        --enable-rbac-authorization true --retention-days 7 -o none
fi
KV_ID=$(az keyvault show -n "$KV" --query id -o tsv)
KV_URL=$(az keyvault show -n "$KV" --query properties.vaultUri -o tsv)
echo "key vault $KV ok ($KV_URL)"

ME=$(az ad signed-in-user show --query id -o tsv)
if [ -z "$(az role assignment list --assignee "$ME" --scope "$KV_ID" --role 'Key Vault Crypto Officer' --query '[0].id' -o tsv)" ]; then
    az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
        --role "Key Vault Crypto Officer" --scope "$KV_ID" -o none
    echo "role assigned; waiting for RBAC to propagate"
fi

for i in $(seq 30); do
    if az keyvault key show --vault-name "$KV" -n "$KEY" -o none 2>/dev/null; then break; fi
    if az keyvault key create --vault-name "$KV" -n "$KEY" --kty RSA --size 2048 --ops wrapKey unwrapKey -o none 2>/dev/null; then break; fi
    sleep 10
done
KEY_ID=$(az keyvault key show --vault-name "$KV" -n "$KEY" --query key.kid -o tsv)
echo "key $KEY ok ($KEY_ID)"

printf '{"vault_url": "%s", "key_name": "%s", "key_id": "%s", "resource_group": "%s"}\n' \
    "$KV_URL" "$KEY" "$KEY_ID" "$RG" > "$CFG"
echo "wrote $CFG"

# Budget alerts on the resource group (Cost Management REST API; may be unsupported on some offers).
SUB=$(az account show --query id -o tsv)
EMAIL=$(az account show --query user.name -o tsv)
BODY=$(cat <<EOF
{"properties": {"category": "Cost", "amount": 20, "timeGrain": "Monthly",
  "timePeriod": {"startDate": "2026-10-01T00:00:00Z", "endDate": "2027-01-31T00:00:00Z"},
  "notifications": {
    "actual10": {"enabled": true, "operator": "GreaterThanOrEqualTo", "threshold": 50, "contactEmails": ["$EMAIL"], "thresholdType": "Actual"},
    "actual20": {"enabled": true, "operator": "GreaterThanOrEqualTo", "threshold": 100, "contactEmails": ["$EMAIL"], "thresholdType": "Actual"}}}}
EOF
)
if az rest --method put \
    --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.Consumption/budgets/snapshot-proj-budget?api-version=2023-05-01" \
    --body "$BODY" -o none 2>"$CFG_DIR/budget.err"; then
    echo "budget alerts at \$10 and \$20 on $RG -> $EMAIL"
else
    echo "BUDGET NOT CREATED (set it in the portal): $(tail -1 "$CFG_DIR/budget.err")"
fi
