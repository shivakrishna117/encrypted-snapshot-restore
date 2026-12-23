#!/usr/bin/env bash
# Report whether VM sizes are offered without restrictions in each region.
#   REGIONS="indiasouthcentral" SIZES="Standard_D2s_v4" bash azure_check.sh
REGIONS="${REGIONS:-indiasouthcentral eastasia}"
SIZES="${SIZES:-Standard_D2s_v4 Standard_D4s_v4}"

for r in $REGIONS; do
    echo "== $r"
    for s in $SIZES; do
        n=$(az vm list-skus -l "$r" --size "$s" --all -o tsv \
            --query "[?name=='$s'] | [0].length(restrictions)" 2>/dev/null)
        case "$n" in
            "")  echo "  $s: not offered" ;;
            0)   echo "  $s: available" ;;
            *)   echo "  $s: restricted" ;;
        esac
    done
done
