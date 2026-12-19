#!/usr/bin/env bash
set -euo pipefail
export OVERLAY_LAB="$(readlink /proc/self/ns/net)"
exec unshare -Urn python3 scripts/network_lab.py "${1:-results/lab-$(date +%s)}"
