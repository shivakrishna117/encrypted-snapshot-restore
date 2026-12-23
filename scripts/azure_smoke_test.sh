#!/usr/bin/env bash
# Throwaway Azure check: create a VM (no public IP) and a Key Vault, verify nested
# KVM on the VM and key wrap/unwrap in the vault, then delete everything.
#   bash azure_smoke_test.sh [region] [size]
set -uo pipefail

REGION="${1:-indiasouthcentral}"
SIZE="${2:-Standard_D2s_v4}"
RG="securesnap-smoke-$REGION"
VM="smokevm"
KV="ssnap-smoke-$RANDOM$RANDOM"

cleanup() {
    echo "== deleting resource group $RG"
    az group delete -n "$RG" --yes --no-wait
    if [ -n "${KV_CREATED:-}" ]; then
        # Soft-deleted vaults cost nothing, but purge so the test leaves no trace.
        for _ in $(seq 30); do
            az keyvault show-deleted -n "$KV" -o none 2>/dev/null && break
            sleep 5
        done
        az keyvault purge -n "$KV" --no-wait 2>/dev/null && echo "   key vault purge requested"
    fi
}
trap cleanup EXIT

az group create -n "$RG" -l "$REGION" -o none || exit 1

echo "== creating $SIZE in $REGION"
if ! az vm create -g "$RG" -n "$VM" -l "$REGION" --size "$SIZE" \
        --image Ubuntu2404 --security-type Standard \
        --public-ip-address "" --nsg "" \
        --os-disk-size-gb 30 --storage-sku StandardSSD_LRS \
        --admin-username azureuser --generate-ssh-keys -o none; then
    echo "VM creation failed"; exit 1
fi

echo "== nested virtualization check (run-command, no SSH needed)"
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunShellScript \
    --scripts "lscpu | grep -E 'Model name|Virtualization|^CPU\(s\)'; ls -l /dev/kvm || echo NO_KVM" \
    --query "value[0].message" -o tsv

echo "== key vault check"
ME=$(az ad signed-in-user show --query id -o tsv)
az keyvault create -n "$KV" -g "$RG" -l "$REGION" --enable-rbac-authorization true -o none || exit 1
KV_CREATED=1
KV_ID=$(az keyvault show -n "$KV" --query id -o tsv)
az role assignment create --assignee-object-id "$ME" --assignee-principal-type User \
    --role "Key Vault Crypto Officer" --scope "$KV_ID" -o none
# RBAC assignments take a moment to propagate
for _ in $(seq 12); do
    az keyvault key create --vault-name "$KV" -n tenant-kek --kty RSA --size 2048 -o none 2>/dev/null && break
    sleep 10
done
DEK=$(head -c 32 /dev/urandom | base64)
WRAPPED=$(az keyvault key encrypt --vault-name "$KV" -n tenant-kek -a RSA-OAEP-256 \
    --value "$DEK" --data-type base64 --query result -o tsv)
UNWRAPPED=$(az keyvault key decrypt --vault-name "$KV" -n tenant-kek -a RSA-OAEP-256 \
    --value "$WRAPPED" --data-type base64 --query result -o tsv)
if [ "$DEK" = "$UNWRAPPED" ]; then
    echo "   wrap/unwrap of a 256-bit DEK: OK"
else
    echo "   wrap/unwrap FAILED"
fi
