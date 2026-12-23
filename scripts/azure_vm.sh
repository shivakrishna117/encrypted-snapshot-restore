#!/usr/bin/env bash
# Phase 4 benchmark VM, one per session: create -> setup -> run -> pull -> delete (same day).
#   bash azure_vm.sh create    D4s_v4 in eastasia, StandardSSD, SSH open to this machine's IP only,
#                              system identity with Key Vault Crypto User on the project vault,
#                              auto-shutdown 23:30 IST as a safety net
#   bash azure_vm.sh setup     copy the code + kv.json, install everything (vm_setup.sh), build
#   bash azure_vm.sh sync      copy the code again (after local edits)
#   bash azure_vm.sh ssh [cmd] shell, or run one command in ~/securesnap on the VM
#   bash azure_vm.sh pull      copy results/ back into the local results/ folder
#   bash azure_vm.sh delete    delete the VM, its disk, NIC, public IP, NSG and VNET (everything named snapvm*)
#   bash azure_vm.sh status    what exists and whether it is running
set -euo pipefail
RG=rg-snapshot-proj
LOC=eastasia
VM=snapvm
SIZE=${SIZE:-Standard_D4s_v4}
USER_VM=azureuser
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(dirname "$HERE")"
KEY="$HOME/.ssh/id_rsa"
SSH_OPTS=(-i "$KEY" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$HOME/.ssh/known_hosts_snapvm" -o ConnectTimeout=15)

ip() { az vm show -d -g "$RG" -n "$VM" --query publicIps -o tsv; }
remote() { ssh "${SSH_OPTS[@]}" "$USER_VM@$(ip)" "$@"; }
push() {
    # Code only: no build output, caches or results.
    tar -C "$SRC" --exclude=__pycache__ --exclude=results -czf - . | remote "mkdir -p securesnap/results && tar -C securesnap -xzf -"
}

case "${1:-status}" in
create)
    [ -f "$KEY" ] || ssh-keygen -q -t rsa -b 3072 -f "$KEY" -N ""
    MYIP=$(curl -fsS https://api.ipify.org)
    echo "creating $SIZE in $LOC (SSH allowed from $MYIP only)"
    az vm create -g "$RG" -n "$VM" -l "$LOC" --size "$SIZE" \
        --image Ubuntu2404 --security-type Standard \
        --os-disk-size-gb 64 --storage-sku StandardSSD_LRS --os-disk-delete-option Delete \
        --nic-delete-option Delete --public-ip-sku Standard --nsg-rule NONE \
        --admin-username "$USER_VM" --ssh-key-values "$KEY.pub" \
        --assign-identity '[system]' --tags purpose=snapvm -o none
    az network nsg rule create -g "$RG" --nsg-name "${VM}NSG" -n ssh-from-me --priority 100 \
        --source-address-prefixes "$MYIP/32" --destination-port-ranges 22 --access Allow --protocol Tcp -o none
    az vm auto-shutdown -g "$RG" -n "$VM" --time 1800 -o none   # 18:00 UTC = 23:30 IST
    PRINCIPAL=$(az vm show -g "$RG" -n "$VM" --query identity.principalId -o tsv)
    KV_ID=$(az keyvault list -g "$RG" --query '[0].id' -o tsv)
    az role assignment create --assignee-object-id "$PRINCIPAL" --assignee-principal-type ServicePrincipal \
        --role "Key Vault Crypto User" --scope "$KV_ID" -o none
    echo "VM up at $(ip). Next: bash azure_vm.sh setup"
    ;;
setup)
    for _ in $(seq 20); do remote true 2>/dev/null && break; sleep 6; done
    push
    remote "mkdir -p fc/ss/keys"
    scp "${SSH_OPTS[@]}" "$HOME/fc/ss/keys/kv.json" "$USER_VM@$(ip):fc/ss/keys/kv.json"
    remote "bash securesnap/scripts/vm_setup.sh" 2>&1 | tail -25
    ;;
sync) push ;;
ssh)
    shift
    if [ $# -eq 0 ]; then ssh "${SSH_OPTS[@]}" "$USER_VM@$(ip)"; else remote "cd securesnap && $*"; fi
    ;;
pull)
    mkdir -p "$SRC/results"
    remote "tar -C securesnap/results -czf - ." | tar -C "$SRC/results" -xzf -
    ls -lt "$SRC/results" | head -15
    ;;
delete)
    az vm delete -g "$RG" -n "$VM" --yes -o none 2>/dev/null || true
    # Everything the VM created is named snapvm* (disk, NIC, public IP, NSG, VNET); the vault is not.
    # Order matters: NIC before public IP / NSG / VNET.
    for type in Microsoft.Compute/disks Microsoft.Network/networkInterfaces Microsoft.Network/publicIPAddresses \
                Microsoft.Network/networkSecurityGroups Microsoft.Network/virtualNetworks; do
        for id in $(az resource list -g "$RG" --resource-type "$type" --query "[?starts_with(name, '$VM')].id" -o tsv); do
            az resource delete --ids "$id" -o none 2>/dev/null && echo "deleted $(basename "$id")" || true
        done
    done
    bash "$HERE/azure_vm.sh" status
    ;;
status)
    az vm list -d -g "$RG" --query '[].{name:name, size:hardwareProfile.vmSize, power:powerState, ip:publicIps}' -o table
    echo "-- billable leftovers in $RG (should be only the Key Vault):"
    az resource list -g "$RG" --query '[].{type:type, name:name}' -o table
    ;;
*) sed -n 2,11p "$0"; exit 1 ;;
esac
