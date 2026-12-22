"""Kill a real intermediate peer while the lookup is waiting for its TCP RPC."""
from pathlib import Path
import json
import os
import re
import signal
import subprocess as sp
import sys
import time
from run_scale_experiment import available_port, wait_ready, revision


def verify(r):
    a,b,c,d = (r["ids"][i] for i in "abcd")
    replies = re.findall(r"^peer=(\w+) round=(\d+) returned=([a-f0-9,]+)",r["stdout"],re.M)
    if not (len({a,b,c,d}) == 4 and set(r["initial"]) == {b,c}
            and r["start"] < r["socket_seen"] < r["kill"] < r["finish"]
            and r["socket"].split()[2] == "0100007F:%04X" % r["port"]
            and r["socket"].split()[3] == "01" and r["exit"] == -9
            and "FIND_NODE peer failed: "+b in r["stderr"]
            and any(peer==c and rnd=="1" and d in ids.split(",") for peer,rnd,ids in replies)
            and any(peer==d and int(rnd)>1 for peer,rnd,_ in replies)
            and "contact="+d+" endpoint=" in r["stdout"] and "found=true" in r["stdout"]
            and r["returncode"]==0):
        raise RuntimeError("intermediate failure proof incomplete")


def run(node,root,delay=False):
    servers,ports,ids,configs = {},{},{},{}
    root.mkdir(exist_ok=True)
    lookup = None
    def cli(name,*args):
        return sp.check_output([node,configs[name],*args],text=True,timeout=12).strip()
    try:
        for name in "abcd":
            config=json.loads(Path("configs/node-a.json").read_text())
            ports[name]=available_port()
            config.update(port=ports[name],state_dir=str(root/name),timeout_seconds=5)
            configs[name]=root/(name+".json")
            configs[name].write_text(json.dumps(config))
            log=root/(name+".log")
            with log.open("w") as f:
                servers[name]=sp.Popen([node,configs[name],"serve"],stdout=f,stderr=sp.STDOUT)
            wait_ready(servers[name],log)
            ids[name]=cli(name,"id")
        for src,dst in ("ab","ac","cd"):
            cli(src,"find-node",str(ports[dst]),ids[dst])
        snapshot=json.loads((root/"a/routing-state.json").read_text())
        record=dict(ids=ids,port=ports["b"],revision=revision(),mode="netem" if delay else "pause",
                    initial=[c["id"] for bucket in snapshot["buckets"] for c in bucket["contacts"]])
        victim=servers["b"]
        if delay:
            if os.environ.get("OVERLAY_LAB") in (None,os.readlink("/proc/self/ns/net")):
                raise RuntimeError("isolated namespace required")
            sp.run(["tc","qdisc","add","dev","lo","root","netem","delay","120ms"],check=True)
        else:
            victim.send_signal(signal.SIGSTOP)
        record["start"]=time.monotonic_ns()
        lookup=sp.Popen([node,configs["a"],"find-node","auto",ids["d"]],text=True,
                        stdout=sp.PIPE,stderr=sp.PIPE)
        deadline=time.monotonic()+4
        while time.monotonic()<deadline and lookup.poll() is None:
            sockets=set()
            for fd in Path(f"/proc/{lookup.pid}/fd").iterdir():
                try:
                    sockets.add(os.readlink(fd))
                except FileNotFoundError:
                    pass
            for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
                cols=line.split()
                if (cols[2]=="0100007F:%04X"%ports["b"] and cols[3]=="01"
                        and "socket:["+cols[9]+"]" in sockets):
                    record.update(socket=line,socket_seen=time.monotonic_ns())
                    record["kill"]=time.monotonic_ns()
                    victim.kill()
                    record["exit"]=victim.wait(timeout=2)
                    break
            if "kill" in record:
                break
        stdout,stderr=lookup.communicate(timeout=20)
        record.update(stdout=stdout,stderr=stderr,returncode=lookup.returncode,finish=time.monotonic_ns())
        (root/"candidate.json").write_text(json.dumps(record,indent=2))
        verify(record)
        print("Candidate lost during lookup, live target reached via alternate peer",root)
    finally:
        for proc in [lookup,*servers.values()]:
            if proc and proc.poll() is None:
                proc.kill()
                proc.wait()


if __name__=="__main__":
    run(Path(sys.argv[1]),Path(sys.argv[2]))
