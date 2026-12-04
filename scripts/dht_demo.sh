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

port_for() {
    case "$1" in
        a) printf '%s' "$port_a" ;;
        b) printf '%s' "$port_b" ;;
        c) printf '%s' "$port_c" ;;
        d) printf '%s' "$port_d" ;;
        *) return 1 ;;
    esac
}

id_for() {
    case "$1" in
        a) printf '%s' "$node_a_id" ;;
        b) printf '%s' "$node_b_id" ;;
        c) printf '%s' "$node_c_id" ;;
        d) printf '%s' "$node_d_id" ;;
        *) return 1 ;;
    esac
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
node_a_id=$("$node" "$run_dir/a.json" id)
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
mapfile -t replica_ids < <(sed -nE 's/^replica=([0-9a-f]{64}) status=(stored|refreshed)$/\1/p' "$run_dir/publish.log")
[[ "${#replica_ids[@]}" -eq 3 ]]

keeper_name=
for candidate in b c d; do
    candidate_id=$(id_for "$candidate")
    if printf '%s\n' "${replica_ids[@]}" | grep -qx "$candidate_id"; then
        keeper_name=$candidate
        break
    fi
done
[[ -n "$keeper_name" ]]
printf 'selected_keeper=%s id=%s\n' "$keeper_name" "$(id_for "$keeper_name")" | tee "$run_dir/keeper.log"

query_name=b
[[ "$keeper_name" == b ]] && query_name=c
[[ "$keeper_name" == c ]] && query_name=b
[[ "$keeper_name" == d ]] && query_name=b
"$node" "$run_dir/$query_name.json" find-value "$port_a" "$record_key" >"$run_dir/find-before-failure.log"
grep -q "record_key=$record_key" "$run_dir/find-before-failure.log"

kill "${pids[$keeper_name]}" 2>/dev/null || true
wait "${pids[$keeper_name]}" 2>/dev/null || true
unset "pids[$keeper_name]"
"$node" "$run_dir/$query_name.json" find-value "$port_a" "$record_key" >"$run_dir/find-after-keeper-failure.log"
grep -q "record_key=$record_key" "$run_dir/find-after-keeper-failure.log"

bootstrap_after=
for candidate in b c d; do
    if [[ "$candidate" != "$query_name" && "$candidate" != "$keeper_name" ]]; then
        bootstrap_after=$candidate
        break
    fi
done
[[ -n "$bootstrap_after" ]]

kill "${pids[a]}" 2>/dev/null || true
wait "${pids[a]}" 2>/dev/null || true
unset 'pids[a]'
"$node" "$run_dir/$query_name.json" find-node "$(port_for "$bootstrap_after")" "$(id_for "$query_name")" >"$run_dir/find-node-after-bootstrap-failure.log"
grep -q "found=" "$run_dir/find-node-after-bootstrap-failure.log"
"$node" "$run_dir/$query_name.json" find-value "$(port_for "$bootstrap_after")" "$record_key" >"$run_dir/find-value-after-bootstrap-failure.log"
grep -q "record_key=$record_key" "$run_dir/find-value-after-bootstrap-failure.log"
echo "DHT demo passed: bootstrap discovery, three STORE replicas, and FIND_VALUE after keeper failure"
echo "DHT demo passed: FIND_NODE and FIND_VALUE after bootstrap failure"
echo "Logs: $run_dir"
exit 0

