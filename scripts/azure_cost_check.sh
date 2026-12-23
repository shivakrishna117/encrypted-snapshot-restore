#!/usr/bin/env bash
# Read-only check of everything that can bill on the subscription: all resources per group,
# VMs with power state, disks, public IPs, and month-to-date cost if the API allows it.
set -uo pipefail
echo "== resource groups"
az group list --query '[].{name:name, location:location}' -o table
echo; echo "== all resources"
az resource list --query '[].{group:resourceGroup, type:type, name:name, location:location}' -o table
echo; echo "== VMs (power state)"
az vm list -d --query '[].{group:resourceGroup, name:name, size:hardwareProfile.vmSize, power:powerState}' -o table
echo; echo "== managed disks (bill even when the VM is deallocated)"
az resource list --resource-type Microsoft.Compute/disks --query '[].{group:resourceGroup, name:name, sku:sku.name}' -o table
echo; echo "== public IPs (bill while they exist)"
az network public-ip list --query '[].{group:resourceGroup, name:name, ip:ipAddress, sku:sku.name}' -o table
echo; echo "== month-to-date cost by resource group (Cost Management)"
SUB=$(az account show --query id -o tsv)
BODY='{"type":"ActualCost","timeframe":"MonthToDate","dataset":{"granularity":"None","aggregation":{"cost":{"name":"Cost","function":"Sum"}},"grouping":[{"type":"Dimension","name":"ResourceGroupName"}]}}'
az rest --method post \
    --url "https://management.azure.com/subscriptions/$SUB/providers/Microsoft.CostManagement/query?api-version=2023-03-01" \
    --body "$BODY" --query 'properties.rows' -o tsv 2>&1 | tail -20
