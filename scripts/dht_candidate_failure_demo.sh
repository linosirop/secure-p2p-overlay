#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results
exec python3 scripts/candidate.py "${1:-build/overlay_node}" "$(mktemp -d results/candidate.XXXXXXXX)"
