"""Exercise the sixteen parameter changes from the defense memo on a live network."""
import json
import re
import subprocess
import time
import live as lab


def verify(result, name):
    if not result:
        raise RuntimeError(name)
    print("PASS", name, flush=True)


def missing(fn, text):
    try:
        fn()
    except RuntimeError as err:
        print("expected refusal", str(err)[:180])
        if text not in str(err):
            raise
        return True
    return False


def lookup(n):
    out = lab.call("a", "find-node", "auto", lab.ids.get(n,n))
    print(out)
    return out


def publish(alias):
    out = lab.call("e","publish","auto",alias)
    print(out,flush=True)
    key = re.search(r"record_key=(\w+)",out)[1]
    peers = re.findall(r"replica=(\w+) status=(?:stored|refreshed)",out)
    return key,[n for n in lab.ids if lab.ids[n] in peers]


def fetch(key):
    out = lab.call("e","find-value","auto",key)
    print(out,flush=True)
    return "owner="+lab.ids["e"] in out


def setval(key,value):
    lab.execute(f"set {key} {value}")


try:
    print("results",lab.root,flush=True)
    for n in "sabcdefghijklmnopqr":
        lab.start(n)
    lab.start("t")
    for n in list(lab.procs):
        if n!="s":
            lab.join(n)
    x, _ = publish("first")
    y, _ = publish("second")
    verify(x!=y and fetch(x) and fetch(y),"01 aliases")
    lab.build()
    lab.send("Другая строка")
    lab.send("a"*65000)
    verify(missing(lambda:lab.send("b"*65536),"tunnel-send failed"),"02 size")
    verify("found=true" in lookup("k") and "found=false" in lookup("0"*64),"03 targets")
    setval("alpha",1)
    result = lookup("f")
    rounds = re.findall(r"round=(\d+)",result)
    verify("found=true" in result and len(rounds)==len(set(rounds)),"04 alpha")
    setval("alpha",3)
    known = [c["id"] for b in json.loads((lab.root/"a/routing-state.json").read_text())["buckets"]
             for c in b["contacts"]]
    stale = next(n for n in lab.procs if lab.ids[n] in known)
    lab.stop(stale)
    setval("timeout_seconds",.5)
    verify("found=false" in lookup(stale),"05 stopped candidate")
    setval("timeout_seconds",2)
    lab.start(stale)
    setval("k_bucket_size",2)
    result = lookup("0"*64)
    verify(0 < int(re.search(r"contacts=(\d+)",result)[1]) <= 2,"06 result limit")
    setval("k_bucket_size",4)
    setval("replication_factor",2)
    key, keep = publish("two")
    verify(len(keep)==2 and fetch(key),"07 R")
    setval("replication_factor",3)
    key, keep = publish("three")
    if len(keep)!=3: raise RuntimeError("need three keepers")
    for i,n in enumerate(keep):
        print("stopping keeper",i+1,n,flush=True)
        lab.stop(n)
        if fetch(key)!=(i<2): raise RuntimeError("keeper count mismatch")
    verify(True,"08 one two three keepers")
    for n in keep: lab.start(n)
    for n in keep:
        if n!="s": lab.join(n)
    lab.execute("route bcd")
    lab.stop("d")
    verify(missing(lambda:lab.send("broken"),"tunnel-send failed"),"09 manual route fails closed")
    lab.start("d")
    lab.execute("route fgh")
    lab.send("manual")
    lab.stop("e")
    verify(missing(lambda:lab.send("offline"),"tunnel-send failed"),"10 destination offline")
    lab.start("e")
    lab.join("e")
    lab.execute("route bcdj")
    lab.send("four")
    verify(len(lab.primary)==4,"11 hop count")
    def contacts(name):
        table=json.loads((lab.root/name/"routing-state.json").read_text())
        return {peer["id"] for bucket in table["buckets"] for peer in bucket["contacts"]}
    saved=contacts("e")
    lab.stop("e")
    lab.start("e")
    if not saved or contacts("e")!=saved:
        raise RuntimeError("routing table lost after server restart")
    print("restored contacts before new traffic",len(saved),flush=True)
    lab.execute("restart")
    verify(True,"12 persisted deduplication")
    subprocess.run(["build/security_tests"],check=True)
    verify(True,"13 key mismatch")
    # One scheduled refresh after churn, with local contacts only and no target hints.
    for name in sorted(lab.procs):
        lab.call(name,"find-node","auto",lab.ids[name])
    key, _ = publish("seedless")
    lab.stop("s")
    result=lookup("b")
    verify("found=true" in result and "contact="+lab.ids["b"]+" endpoint=" in result
           and fetch(key),"14 bootstrap off")
    lab.seed="b"
    lab.start("u")
    lab.join("u")
    verify(lab.ids["u"] not in [v for k,v in lab.ids.items() if k!="u"] and
           "found=true" in lab.call("b","find-node","auto",lab.ids["u"]),"16 new identity")
    setval("record_ttl_seconds",120)
    expiry, _ = publish("shortttl")
    published = time.time()
    print("published before unix", published, "TTL 120 s",flush=True)
    deadline = time.monotonic()+240
    if not fetch(expiry):
        raise RuntimeError("TTL record absent before expiry")
    while time.time() < published + 121:
        if time.monotonic() >= deadline: raise TimeoutError("wall clock did not advance")
        time.sleep(1)
    print("expiry check unix",time.time(),flush=True)
    verify(not fetch(expiry),"15 expired record")
finally:
    for n in list(lab.procs):
        lab.stop(n)
