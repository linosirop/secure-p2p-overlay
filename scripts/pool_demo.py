"""Crash an observed relay. Never give the pool a route, failure event or recovery command."""
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

from run_scale_experiment import available_port, wait_ready, utc_now

node = Path("build/overlay_node").resolve()
interactive = "--interactive" in sys.argv[2:]
out = Path(sys.argv[1]).resolve()
out.mkdir(parents=True, exist_ok=False)
servers, configs, ids, ports, logs = [], [], [], [], []
pool = None
events = queue.Queue()
raw = (out / "events.jsonl").open("w")


def log(event):
    stamp = time.monotonic_ns()
    print(json.dumps(dict(ns=stamp, utc=utc_now(), event=event)), file=raw, flush=True)
    if interactive and not event.startswith(("peer=", "received ")):
        print(event, flush=True)
    return stamp


def reader():
    for line in pool.stdout:
        events.put((line.strip(), log(line.strip())))
    events.put((None, log("EOF")))


def expect(prefix):
    end = time.monotonic() + 60
    while True:
        line, stamp = events.get(timeout=max(0, end-time.monotonic()))
        if line is None:
            raise RuntimeError(f"pool stopped while waiting for {prefix}")
        if line.startswith(prefix):
            return line, stamp


def send(text):
    log("send " + text)
    print("send " + text, file=pool.stdin, flush=True)
    return expect("app_ack ")


def field(line, name):
    return re.search(r"\b"+name+r"=(\S+)", line)[1]


def verify(ok, reason):
    if not ok:
        raise RuntimeError(reason)


try:
    log("commit=" + subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip())
    for i in range(20):
        cfg = json.loads(Path("configs/node-a.json").read_text())
        port = available_port()
        while port in ports:
            port = available_port()
        ports.append(port)
        cfg.update(port=port, state_dir=str(out / f"private-{i}"), timeout_seconds=10,
                   heartbeat_ms=300, relay_count=3, pool_size=3)
        path = out / f"node-{i}.json"
        path.write_text(json.dumps(cfg))
        configs.append(path)
        logfile = out / f"node-{i}.log"
        logs.append(logfile.open("wb"))
        servers.append(subprocess.Popen([node, path, "serve"], stdout=logs[-1], stderr=subprocess.STDOUT))
        wait_ready(servers[-1], logfile)
        ids.append(subprocess.check_output([node, path, "id"], text=True).strip())
        log(f"node={i} id={ids[-1]} pid={servers[-1].pid} port={port}")
        if i:
            subprocess.run([node, path, "find-node", str(ports[i-1]), ids[i]], check=True,
                           stdout=logs[-1], stderr=subprocess.STDOUT, timeout=60)

    pool = subprocess.Popen([node, configs[-1], "pool", ids[0]], text=True, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    active = [expect("ACTIVE ")[0] for _ in range(3)]
    groups = [field(line, "relays").strip(",").split(",") for line in active]
    verify(len(set(sum(groups, []))) == 9, "relays overlap")
    ready, _ = expect("READY ")
    before, _ = send("before")
    verify(field(before, "tunnel_id") == field(ready, "id"), "wrong initial route")
    position = int(input("Остановить ретранслятор 1, 2 или 3? ")) if interactive else 2
    verify(1 <= position <= 3, "invalid relay position")
    victim = ids.index(groups[0][position-1])
    start = log(f"SIGKILL node={victim} id={ids[victim]}")
    servers[victim].kill()
    verify(servers[victim].wait(5) == -9, "relay did not die by SIGKILL")
    degraded, detected = expect("DEGRADED ")
    verify(field(degraded, "id") == field(ready, "id"), "unrelated degradation")
    switched, switched_at = expect("SWITCHED ")
    verify(field(switched, "id") in [field(l, "id") for l in active[1:]], "invalid switchover")
    rebuilt, rebuilt_at = expect("ACTIVE ")
    verify(ids[victim] not in rebuilt and field(rebuilt, "id") not in [field(l, "id") for l in active],
           "replacement not fresh")
    expect("READY ")
    after, ack = send("after")
    verify(field(after, "tunnel_id") == field(switched, "id"), "wrong recovery route")
    print("quit", file=pool.stdin, flush=True)
    verify(pool.wait(30) == 0, "pool shutdown failed")
    thread.join()
    history = subprocess.check_output([node, configs[0], "message-history"], text=True)
    (out / "history.jsonl").write_text(history)
    rows = [json.loads(l) for l in history.splitlines()]
    verify(len(rows) == 2, "wrong delivery count")
    for row, text, line in zip(rows, ["before", "after"], [before, after]):
        verify(row["text"] == text and field(line, "message_id") in row.values(), "history mismatch")
    stats = {k: (v-start)/1e6 for k,v in dict(detection_ms=detected, switch_ms=switched_at,
             rebuilt_ms=rebuilt_at, confirmed_after_rebuild_ms=ack).items()}
    (out / "timing.json").write_text(json.dumps(stats, indent=2))
    print(stats)
finally:
    for proc in [pool, *servers]:
        if proc and proc.poll() is None:
            proc.kill()
            proc.wait()
    for handle in logs:
        handle.close()
    raw.close()
