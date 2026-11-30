#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
node=${1:-build/overlay_node}
checks=${2:-}
if [[ ! -x "$node" ]]; then
    echo "Сначала соберите overlay_node по инструкции в README.md" >&2
    exit 1
fi
mkdir -p results
run_dir=$(mktemp -d results/stage1.XXXXXX)
"$node" configs/node-a.json serve >"$run_dir/node-a.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true' EXIT
for ((attempt=0; attempt<50; attempt++)); do
    if grep -q 'listening on' "$run_dir/node-a.log" || ! kill -0 "$server_pid" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
peer_port=$(sed -nE 's/^listening on .*:([0-9]+)$/\1/p' "$run_dir/node-a.log")
if [[ -z "$peer_port" ]]; then
    cat "$run_dir/node-a.log" >&2
    exit 1
fi
"$node" configs/node-b.json ping "$peer_port" 'Проверка TCP' 2>&1 | tee "$run_dir/node-b.log"
if [[ -n "$checks" ]]; then
    "$checks" "$peer_port"
    for diagnostic in 'unknown version' 'unknown message type' 'invalid JSON' \
        'incomplete header' 'incomplete payload' 'frame timed out' 'connection limit reached'; do
        grep -Fq "$diagnostic" "$run_dir/node-a.log"
    done
fi
cat "$run_dir/node-a.log"
echo "Журналы: $run_dir"
