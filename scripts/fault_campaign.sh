#!/usr/bin/env bash
# A2 fault-injection campaign (offline, no VM): two fresh encryptions of the base memory file, then
# faultinject over --trials random faults. Usage: bash fault_campaign.sh [trials] [tag]
set -euo pipefail
TRIALS=${1:-10000}
TAG=${2:-laptop}
T=$HOME/ss-target/release
W=$HOME/fc/ss/faultinj
rm -rf "$W"; mkdir -p "$W"
"$T/snaptool" encrypt "$HOME/fc/ss/base/vm.mem" "$W/a" --name fn --version 7 > /dev/null
"$T/snaptool" encrypt "$HOME/fc/ss/base/vm.mem" "$W/b" --name fn --version 6 > /dev/null
cd "$(dirname "$0")/../rust"
"$T/faultinject" "$W/a" "$W/b" --trials "$TRIALS" --out "../results/fault_injection_$TAG.csv"
rm -rf "$W"
