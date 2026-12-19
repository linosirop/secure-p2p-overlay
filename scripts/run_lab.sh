#!/usr/bin/env bash
set -euo pipefail
export OVERLAY_LAB=1
exec unshare -Urn python3 scripts/network_lab.py "${1:-results/lab-$(date +%s)}"
