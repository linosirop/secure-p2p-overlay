#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p results
run_dir=$(mktemp -d results/stage1.XXXXXX)
python3 -m overlay.node configs/node-a.json serve >"$run_dir/node-a.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
for ((attempt=0; attempt<50; attempt++)); do
    if grep -q 'listening on' "$run_dir/node-a.log"; then
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        cat "$run_dir/node-a.log"
        exit 1
    fi
    sleep 0.1
done
if ! grep -q 'listening on' "$run_dir/node-a.log"; then
    cat "$run_dir/node-a.log"
    exit 1
fi
peer_port=$(python3 -c 'import json; from pathlib import Path; print(json.loads(Path("configs/node-a.json").read_text())["port"])')
python3 -m overlay.node configs/node-b.json ping "$peer_port" 'Проверка TCP' 2>&1 | tee "$run_dir/node-b.log"
cat "$run_dir/node-a.log"
echo "Журналы: $run_dir"
