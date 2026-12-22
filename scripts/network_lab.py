"""Run only inside a dedicated user and network namespace (see run_lab.sh)."""
import hashlib
import random
import signal
import os
import shutil
import json
from pathlib import Path
import queue
import re
import subprocess
import sys
import threading
import time

from run_scale_experiment import available_port, wait_ready, utc_now, revision

node = Path("build/overlay_node").resolve()
interactive = False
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


def run(*args):
    log(" ".join(str(x) for x in args))
    data = subprocess.check_output(args, text=True)
    if data:
        log(data)
    return data


def tc(*args):
    run("tc", *args)


def counter():
    data = json.loads(subprocess.check_output(["ip", "-s", "-j", "link", "show", "lo"]))
    return data[0]["stats64"]["tx"]["bytes"]


def start(strategy, seed):
    global pool, thread, events
    config = json.loads(configs[-1].read_text())
    config.update(strategy=strategy, seed=seed)
    configs[-1].write_text(json.dumps(config))
    events = queue.Queue()
    start = log(f"start {strategy} seed={seed}")
    pool = subprocess.Popen([node, configs[-1], "pool", ids[0]], text=True, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    _, building = expect("BUILDING ")
    active, built = expect("ACTIVE ")
    _, ready = expect("READY ")
    measure("build", (built-building)/1e6, strategy=strategy, seed=seed,
            pool_ms=(ready-start)/1e6, relays=field(active,"relays"))
    return [ids.index(k) for k in field(active,"relays").strip(",").split(",")]


def close():
    print("quit", file=pool.stdin, flush=True)
    verify(pool.wait(60)==0, "pool shutdown")
    thread.join()


def measure(metric, value, **details):
    row = dict(metric=metric, value=value, utc=utc_now(), **details)
    print(json.dumps(row), file=observations, flush=True)


def messages(case, n, seed):
    for j in range(n):
        marker = f"CONTROL-PANIN-9f2ad7-{case}-{seed}-{j}"
        t = time.monotonic_ns()
        ack, end = send(marker)
        measure("message_ms", (end-t)/1e6, case=case, seed=seed, index=j, id=field(ack,"message_id"))


def send_files():
    for size in (65536, 524288):
        for j in range(5):
            f = out / f"payload{size}-{j}.bin"
            f.write_bytes(random.Random(101+j).randbytes(size))
            before = counter()
            t = time.monotonic_ns()
            print("file", f, file=pool.stdin, flush=True)
            ack, end = expect("file_ack ")
            total = counter()-before
            target = out/"private-0"/"received"/(ids[-1]+"-"+field(ack,"id")+"-"+f.name)
            sha = hashlib.sha256(target.read_bytes()).hexdigest()
            verify(sha == hashlib.sha256(f.read_bytes()).hexdigest(), "digest mismatch")
            measure("goodput_Bps", size*1e9/(end-t), size=size, elapsed_ns=end-t,
                    tx_bytes=total, extra_fraction=1-size/total, sha256=sha, index=j)


def impair_subset():
    tc("qdisc","replace","dev","lo","root","handle","1:","prio","bands","3","priomap",*(["0"]*16))
    tc("qdisc","add","dev","lo","parent","1:3","handle","30:","netem","delay","4ms")
    for i in range(1,19,3):
        tc("filter","add","dev","lo","parent","1:","protocol","ip","flower","ip_proto","tcp",
           "dst_port",str(ports[i]),"classid","1:3")


capture = maint = None
observations = (out/"observations.jsonl").open("w")
try:
    verify(os.environ.get("OVERLAY_LAB") and os.readlink("/proc/self/ns/net") !=
           os.environ["OVERLAY_LAB"], "use run_lab.sh")
    run("ip","link","set","lo","up")
    import candidate
    candidate.run(node,out/"candidate",delay=True)
    tc("-s","qdisc","show","dev","lo")
    tc("qdisc","del","dev","lo","root")
    shutil.copyfile(out/"candidate/candidate.json",out/"candidate.json")
    commit = revision()
    (out/"manifest.json").write_text(json.dumps(dict(commit=commit, start=utc_now(),
        binary_sha256=hashlib.sha256(node.read_bytes()).hexdigest(), clock="monotonic_ns", N=20,
        k=4, alpha=3, R=3, timeout=10, bootstrap="predecessor", seeds=list(range(101,106)),
        netem=["baseline","3ms","0.5% loss","4ms on every third candidate"], kernel=run("uname","-r"))))
    for i in range(20):
        cfg = json.loads(Path("configs/node-a.json").read_text())
        port = available_port()
        while port in ports:
            port = available_port()
        ports.append(port)
        cfg.update(port=port, state_dir=str(out / f"private-{i}"), timeout_seconds=10,
                   heartbeat_ms=10000, max_connections=32, refresh_seconds=2, republish_seconds=3, relay_count=3, pool_size=3)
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

    maint = subprocess.Popen([node,configs[-1],"maintain","demo6"], stdout=(out/"maintenance.log").open("w"),
                             stderr=subprocess.STDOUT)
    time.sleep(4.5)
    maint.terminate()
    maint.wait()
    verify((out/"maintenance.log").read_text().count("republish complete")>=2, "republish failed")

    path = start("rating",101)
    capture = subprocess.Popen(["tcpdump","-Z","root","-i","lo","-s0","-U","-w",out/"relay.pcap",
                                "tcp","port",str(ports[path[0]])],stderr=(out/"capture.log").open("w"),env=dict(os.environ,LC_ALL="C"))
    deadline=time.monotonic()+20
    while "listening on lo" not in (out/"capture.log").read_text(errors="replace"):
        verify(capture.poll() is None and time.monotonic()<deadline, "tcpdump not ready, see capture.log")
        time.sleep(.05)
    log("capture ready on lo")
    messages("first",1,101)
    messages("warm",30,101)
    deadline=time.monotonic()+15
    while not (out/"relay.pcap").exists() or (out/"relay.pcap").stat().st_size<=1024:
        verify(capture.poll() is None and time.monotonic()<deadline,"no captured packets")
        time.sleep(.05)
    time.sleep(1.2)
    capture.send_signal(signal.SIGINT)
    verify(capture.wait(timeout=10)==0, "capture exited with error")
    blob=(out/"relay.pcap").read_bytes()
    verify(len(blob)>1024 and b"CONTROL-PANIN" not in blob, "invalid pcap")
    send_files()
    for case, args in [("delay",["delay","3ms"]),("loss",["loss","0.5%"])]:
        tc("qdisc","replace","dev","lo","root","netem",*args)
        messages(case,30,101)
        tc("-s","qdisc","show","dev","lo")
        tc("qdisc","del","dev","lo","root")
    close()
    impair_subset()
    for seed in range(101,106):
        for strategy in (["rating","random"] if seed%2 else ["random","rating"]):
            start(strategy,seed)
            messages("setup-"+strategy,1,seed)
            messages(strategy,30,seed)
            close()
    tc("-s","qdisc","show","dev","lo")
    tc("qdisc","del","dev","lo","root")
    path = start("rating",106)
    messages("before-cut",1,106)
    victim=path[1]
    log(f"restrict node={victim} port={ports[victim]}")
    tc("qdisc","add","dev","lo","clsact")
    tc("filter","add","dev","lo","egress","protocol","ip","flower","ip_proto","tcp",
       "dst_port",str(ports[victim]),"action","drop")
    expect("DEGRADED ")
    expect("SWITCHED ")
    verify(servers[victim].poll() is None, "restricted process died")
    tc("-s","filter","show","dev","lo","egress")
    expect("READY ")
    messages("during-cut",1,106)
    verify(servers[victim].poll() is None, "restricted process died before ACK")
    log("restricted process alive after ACK")
    tc("-s","filter","show","dev","lo","egress")
    tc("qdisc","del","dev","lo","clsact")
    close()
    shutil.copyfile(out/"private-19"/"profiles.jsonl",out/"profiles.jsonl")
    shutil.copyfile(out/"private-0"/"message-history.jsonl",out/"history.jsonl")
    log("COMPLETE")
finally:
    for proc in [capture, maint, pool, *servers]:
        if proc and proc.poll() is None:
            proc.kill()
            proc.wait()
    for handle in logs:
        handle.close()
    raw.close()
    observations.close()
