#!/usr/bin/env bash
# Try azure_smoke_test.sh across region/size combos until one VM gets created.
HERE="$(cd "$(dirname "$0")" && pwd)"
COMBOS=(
    "eastasia Standard_D2s_v4"
    "eastasia Standard_D2s_v3"
    "koreacentral Standard_D2s_v4"
    "koreacentral Standard_D2s_v3"
    "indiasouthcentral Standard_D2s_v3"
    "uaenorth Standard_D2s_v4"
)
for combo in "${COMBOS[@]}"; do
    # shellcheck disable=SC2086
    out=$(bash "$HERE/azure_smoke_test.sh" $combo 2>&1)
    echo "$out" | grep -E '^(==|   |Virtualization|Model name|CPU|crw|NO_KVM|VM creation failed)|/dev/kvm|SkuNotAvailable' \
        | grep -v 'Exception Details' | cut -c1-200
    echo "$out" | grep -q 'VM creation failed' || break
done
