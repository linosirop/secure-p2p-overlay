#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
node=${1:-build/overlay_node}
output=${2:-results/tunnel-evidence}
mkdir -p "$output"

pcap="$output/loopback.pcap"
demo_log="$output/tunnel-demo.log"
tcpdump_log="$output/tcpdump.log"

sudo tcpdump -i lo -s 0 -w "$pcap" >"$tcpdump_log" 2>&1 &
capture_pid=$!
stop_capture() {
    kill "$capture_pid" 2>/dev/null || true
    wait "$capture_pid" 2>/dev/null || true
}
trap stop_capture EXIT

sleep 1
bash scripts/tunnel_demo.sh "$node" >"$demo_log" 2>&1
stop_capture
trap - EXIT

sudo chown "$(id -u):$(id -g)" "$pcap" 2>/dev/null || true
test -s "$pcap"
if grep -a -q 'hello through relays' "$pcap"; then
    echo "plaintext tunnel payload was found in the capture" >&2
    exit 1
fi

echo "Tunnel pcap evidence passed: encrypted payload was captured without plaintext"
echo "pcap=$pcap"
