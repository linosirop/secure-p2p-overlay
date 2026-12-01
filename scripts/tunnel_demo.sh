#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
node=${1:-build/overlay_node}
if [[ ! -x "$node" ]]; then
    echo "Сначала соберите overlay_node" >&2
    exit 1
fi
mkdir -p results
run_dir=$(mktemp -d results/tunnel.XXXXXX)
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
    "$node" "$run_dir/$name.json" serve >"$run_dir/$name.log" 2>&1 &
    pids["$name"]=$!
done < <(for name in a b c d e; do make_config "$name"; done)

for name in a b c d e; do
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

python3 - "$run_dir" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1]).resolve()
route = {"relays": [str(root / f"{name}.json") for name in "bcd"],
         "destination": str(root / "e.json"), "ttl_seconds": 300}
(root / "route.json").write_text(json.dumps(route), encoding="utf-8")
PY

output=$("$node" "$run_dir/a.json" build-tunnel "$run_dir/route.json")
printf '%s\n' "$output" | tee "$run_dir/build.log"
grep -Eq 'tunnel_id=[0-9a-f-]{36} state=active relays=3' "$run_dir/build.log"
tunnel_id=$(sed -nE 's/^tunnel_id=([0-9a-f-]{36}).*/\1/p' "$run_dir/build.log")
message_output=$("$node" "$run_dir/a.json" tunnel-send "$run_dir/route.json" "$tunnel_id" "hello through relays")
printf '%s\n' "$message_output" | tee "$run_dir/message.log"
grep -Eq 'app_ack message_id=[0-9a-f-]{36} delivered=true bytes=20' "$run_dir/message.log"
for name in b c d e; do grep -q 'received TUNNEL_BUILD' "$run_dir/$name.log"; done
for name in b c d; do grep -q 'received TUNNEL_DATA' "$run_dir/$name.log"; done
grep -q 'application_message id=.*text="hello through relays"' "$run_dir/e.log"
for name in b c d; do
    if grep -q 'hello through relays' "$run_dir/$name.log"; then
        echo "relay $name saw end-to-end plaintext" >&2
        exit 1
    fi
done
echo "Tunnel demo passed: build, end-to-end encrypted data, three relays, destination ACK"
echo "Logs: $run_dir"
