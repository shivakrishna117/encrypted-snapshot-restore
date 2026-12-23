#!/usr/bin/env bash
# List VM families with non-zero vCPU quota in a region.
REGION="${1:-indiasouthcentral}"
az vm list-usage -l "$REGION" -o tsv --query "[].[name.value, currentValue, limit]" \
    | awk '$1 ~ /Family/ && $3 + 0 > 0'