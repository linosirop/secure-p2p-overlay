"""Offline checks for the archived experiments. No overlay processes required."""
from hashlib import sha256
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys

root = Path("evidence/review")


def check(ok, context):
    if not ok:
        raise ValueError(context)


def field(line, name):
    return re.search(r"\b" + name + r"=(\S+)", line)[1]


def rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


for row in (root / "SHA256SUMS").read_text().splitlines():
    digest, filename = row.split("  ", 1)
    check(sha256((root / filename).read_bytes()).hexdigest() == digest, filename)

for path in (root / "measured").glob("*/trial-*"):
    manifest = json.loads((path / "manifest.json").read_text())
    configs = (path / "effective-configs.json").read_bytes()
    check(sha256(configs).hexdigest() == manifest["config_sha256"], path)
    check(all(c["timeout_seconds"] == manifest["timeouts"]["rpc_seconds"]
              for c in json.loads(configs)), path)
subprocess.run([sys.executable, "scripts/audit_lookups.py", root / "measured"], check=True)

samples = []
for i in range(1, 6):
    keeper = root / f"keeper-{i}"
    records = []
    for stage in ("find-before-failure", "find-after-keeper-failure", "find-value-after-bootstrap-failure"):
        records.append(re.search(r"^record_key=\w{64} owner=\w{64} sequence=\d+$",
                                 (keeper / (stage+".log.txt")).read_text(), re.M)[0])
    check(len(set(records)) == 1, keeper)
    check("found=true" in (keeper / "find-node-after-bootstrap-failure.log.txt").read_text(), keeper)

    path = root / f"recovery-{i}"
    events = rows(path / "events.jsonl")
    lines = [e["event"] for e in events]

    def indices(prefix):
        return [j for j, line in enumerate(lines) if line.startswith(prefix + " ")]

    a, b, c, rebuilt = indices("ACTIVE")
    first, second = indices("app_ack")
    sent, resumed = indices("send")
    kill, = indices("SIGKILL")
    degraded, = indices("DEGRADED")
    switch, = indices("SWITCHED")
    check(a < b < c < sent < first < kill < degraded < switch < rebuilt < resumed < second, path)
    victim = field(lines[kill], "id")
    check(victim in field(lines[a], "relays").split(",") and victim not in lines[rebuilt], path)
    check(field(lines[a], "id") == field(lines[degraded], "id") == field(lines[first], "tunnel_id"), path)
    check(field(lines[switch], "id") == field(lines[second], "tunnel_id") != field(lines[a], "id"), path)
    check(len({field(lines[j], "id") for j in (a, b, c, rebuilt)}) == 4, path)
    history = rows(path / "history.jsonl")
    check([(r["message_id"], r["text"]) for r in history] ==
          [(field(lines[first], "message_id"), "before"), (field(lines[second], "message_id"), "after")], path)
    times = [(events[j]["ns"] - events[kill]["ns"]) / 1e6 for j in (degraded, switch, rebuilt, second)]
    timing = json.loads((path / "timing.json").read_text())
    check(times == [timing[k] for k in ("detection_ms", "switch_ms", "rebuilt_ms",
                                        "confirmed_after_rebuild_ms")], path)
    samples.append(times)
print("keeper trials 5, idle relay trials 5, medians (detection, switch, refill, ACK) ms",
      [round(statistics.median(col), 2) for col in zip(*samples)])
