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
done < <(for name in a b c d e f g h; do make_config "$name"; done)

for name in a b c d e f g h; do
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
         "destination": str(root / "e.json"), "ttl_seconds": 300,
         "fallback_relays": [str(root / f"{name}.json") for name in "fgh"]}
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
"$node" "$run_dir/e.json" message-history >"$run_dir/history-export.jsonl" 2>"$run_dir/history-export.log"
grep -q '"text":"hello through relays"' "$run_dir/history-export.jsonl"
grep -q 'message_history entries=1' "$run_dir/history-export.log"
python3 - "$run_dir/state-e/message-history.jsonl" <<'PY'
import json, pathlib, sys
history = pathlib.Path(sys.argv[1])
entries = [json.loads(line) for line in history.read_text(encoding="utf-8").splitlines()]
assert len(entries) == 1, f"expected one persisted message, got {len(entries)}"
assert entries[0]["text"] == "hello through relays"
assert len(entries[0]["message_id"]) == 36
PY
for name in b c d; do
    if grep -q 'hello through relays' "$run_dir/$name.log"; then
        echo "relay $name saw end-to-end plaintext" >&2
        exit 1
    fi
done
close_output=$("$node" "$run_dir/a.json" tunnel-close "$run_dir/b.json" "$tunnel_id")
printf '%s\n' "$close_output" | tee "$run_dir/close.log"
grep -Eq "tunnel_id=$tunnel_id state=closed" "$run_dir/close.log"
for name in b c d e; do grep -q 'received TUNNEL_CLOSE' "$run_dir/$name.log"; done
python3 - "$run_dir/route.json" "$run_dir/route-no-fallback.json" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as source:
    route = json.load(source)
route.pop("fallback_relays", None)
with open(sys.argv[2], "w", encoding="utf-8") as target:
    json.dump(route, target)
PY
if "$node" "$run_dir/a.json" tunnel-send "$run_dir/route-no-fallback.json" "$tunnel_id" "after close" >"$run_dir/after-close.log" 2>&1; then
    echo "closed tunnel accepted another message" >&2
    exit 1
fi

recovery_build=$("$node" "$run_dir/a.json" build-tunnel "$run_dir/route.json")
recovery_tunnel=$(sed -nE 's/^tunnel_id=([0-9a-f-]{36}).*/\1/p' <<<"$recovery_build")
[[ -n "$recovery_tunnel" ]]
kill "${pids[b]}" 2>/dev/null || true
wait "${pids[b]}" 2>/dev/null || true
unset 'pids[b]'
recovery_output=$("$node" "$run_dir/a.json" tunnel-send "$run_dir/route.json" "$recovery_tunnel" "recovered through relays")
printf '%s\n' "$recovery_output" | tee "$run_dir/recovery.log"
grep -Eq 'delivered=true .*recovered=true' "$run_dir/recovery.log"
recovered_tunnel=$(sed -nE 's/.* recovered=true old_tunnel=[0-9a-f-]{36} tunnel_id=([0-9a-f-]{36}) route=.*/\1/p' "$run_dir/recovery.log")
recovered_route=$(sed -nE 's/.* recovered=true old_tunnel=[0-9a-f-]{36} tunnel_id=[0-9a-f-]{36} route=(.*)/\1/p' "$run_dir/recovery.log")
[[ -n "$recovered_tunnel" && -f "$recovered_route" ]]
for name in f g h; do grep -q 'received TUNNEL_BUILD' "$run_dir/$name.log"; grep -q 'received TUNNEL_DATA' "$run_dir/$name.log"; done
grep -q 'application_message id=.*text="recovered through relays"' "$run_dir/e.log"
[[ $(grep -c 'text="recovered through relays"' "$run_dir/e.log") -eq 1 ]]
python3 - "$run_dir/state-e/message-history.jsonl" <<'PY'
import json, pathlib, sys
history = pathlib.Path(sys.argv[1])
entries = [json.loads(line) for line in history.read_text(encoding="utf-8").splitlines()]
recovered = [entry for entry in entries if entry["text"] == "recovered through relays"]
assert len(recovered) == 1, f"expected one persisted recovered message, got {len(recovered)}"
PY
for name in f g h; do
    if grep -q 'recovered through relays' "$run_dir/$name.log"; then
        echo "fallback relay $name saw end-to-end plaintext" >&2
        exit 1
    fi
done
recovered_close=$("$node" "$run_dir/a.json" tunnel-close "$run_dir/f.json" "$recovered_tunnel")
grep -Eq "tunnel_id=$recovered_tunnel state=closed" <<<"$recovered_close"
for name in f g h e; do grep -q 'received TUNNEL_CLOSE' "$run_dir/$name.log"; done
echo "Tunnel demo passed: encrypted delivery, network close, relay failure, configured manual fallback, and resumed delivery"
echo "Logs: $run_dir"
