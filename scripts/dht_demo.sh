#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
node=${1:-build/overlay_node}
if [[ ! -x "$node" ]]; then
    echo "Сначала соберите overlay_node" >&2
    exit 1
fi
mkdir -p results
run_dir=$(mktemp -d results/dht.XXXXXX)
declare -A pids=()
cleanup() {
    for pid in "${pids[@]}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done
    for pid in "${pids[@]}"; do [[ -n "$pid" ]] && wait "$pid" 2>/dev/null || true; done
}
trap cleanup EXIT

make_config() {
    local name=$1
    local port
    port=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
    python3 - "$name" "$port" "$run_dir/state-$name" "$run_dir/$name.json" <<'PY'
import json, sys
with open("configs/node-a.json", encoding="utf-8") as source:
    config = json.load(source)
config["port"] = int(sys.argv[2])
config["state_dir"] = sys.argv[3]
with open(sys.argv[4], "w", encoding="utf-8") as target:
    json.dump(config, target)
PY
    printf '%s %s\n' "$name" "$port"
}

while read -r name port; do
    printf '%s\n' "$port" >"$run_dir/$name.port"
    "$node" "$run_dir/$name.json" serve >"$run_dir/$name.log" 2>&1 &
    pids["$name"]=$!
done < <(for name in a b c d; do make_config "$name"; done)

for name in a b c d; do
    for ((attempt=0; attempt<80; attempt++)); do
        if grep -q 'listening on' "$run_dir/$name.log"; then break; fi
        if ! kill -0 "${pids[$name]}" 2>/dev/null; then
            cat "$run_dir/$name.log" >&2
            exit 1
        fi
        sleep 0.1
    done
    grep -q 'listening on' "$run_dir/$name.log"
done

port_a=$(cat "$run_dir/a.port")
port_b=$(cat "$run_dir/b.port")
port_c=$(cat "$run_dir/c.port")
port_d=$(cat "$run_dir/d.port")
node_b_id=$("$node" "$run_dir/b.json" id)
node_c_id=$("$node" "$run_dir/c.json" id)
node_d_id=$("$node" "$run_dir/d.json" id)
"$node" "$run_dir/b.json" find-node "$port_a" "$node_b_id" >"$run_dir/join-b.log"
"$node" "$run_dir/d.json" find-node "$port_a" "$node_d_id" >"$run_dir/join-d.log"
publish_output=$("$node" "$run_dir/c.json" publish "$port_a" demo-node)
printf '%s\n' "$publish_output" | tee "$run_dir/publish.log"
grep -Eq 'replicas=3/3' "$run_dir/publish.log"
record_key=$(sed -nE 's/^record_key=([0-9a-f]{64}).*/\1/p' "$run_dir/publish.log")
[[ -n "$record_key" ]]
"$node" "$run_dir/b.json" find-value "$port_a" "$record_key" >"$run_dir/find-before-failure.log"
grep -q "record_key=$record_key" "$run_dir/find-before-failure.log"

kill "${pids[a]}" 2>/dev/null || true
wait "${pids[a]}" 2>/dev/null || true
unset 'pids[a]'
"$node" "$run_dir/b.json" find-value "$port_d" "$record_key" >"$run_dir/find-after-failure.log"
grep -q "record_key=$record_key" "$run_dir/find-after-failure.log"
echo "DHT demo passed: bootstrap discovery, three STORE replicas, and FIND_VALUE after bootstrap failure"
echo "Logs: $run_dir"
exit 0

