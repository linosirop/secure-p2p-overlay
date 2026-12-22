"""Validate the archived run without WSL. Generate CSV and SVG from raw data."""
from collections import defaultdict
from pathlib import Path
import csv
import hashlib
import json
import statistics
import sys
import re
from audit_lookups import audit

base = Path(sys.argv[1]) if len(sys.argv)>1 else Path("evidence/release")
data = defaultdict(list)


def check(test, why):
    if not test:
        raise ValueError(why)


def field(row,k):
    line = row if isinstance(row,str) else row["event"]
    return re.search(r"\b"+k+r"=(\S+)",line)[1]


def rows(path):
    return [json.loads(r) for r in path.read_text(encoding="utf-8").splitlines()]


for scheme in ["star","ring","tree","multi-seed"]:
    paths = sorted((base/"four"/scheme).glob("trial-*"))
    check(len(paths)==5, scheme)
    for path in paths:
        samples, nonfull = audit(path)
        check(len(samples)==30 and nonfull>=16,path)
        config = (path/"effective-configs.json").read_bytes()
        manifest = json.loads((path/"manifest.json").read_text())
        check(hashlib.sha256(config).hexdigest()==manifest["config_sha256"],path)
        check(len(json.loads(config))==manifest["N"]==20,path)
        checks = rows(path/"convergence.jsonl")
        a,b = checks[-2:]
        check(b["stable"] and abs(b["total"]-a["total"])<=a["total"]*.1,path)
        for group in (a,b):
            check(len(group["checks"])==20 and sum(
                q["ok"] and "found=true" in q["stdout"] and "contact="+q["target"]+" endpoint=" in q["stdout"]
                for q in group["checks"])>=19,path)
        check([(x["source"],x["target"]) for x in a["checks"]]==
              [(x["source"],x["target"]) for x in b["checks"]],path)
        data["cold_s/"+scheme].append(b["elapsed"])
        for rpc, rounds, ms in samples:
            data["rpc/"+scheme].append(rpc)
            data["rounds/"+scheme].append(rounds)
            data["lookup_ms/"+scheme].append(ms)

lab = base/"lab"
events = [r["event"] for r in rows(lab/"events.jsonl")]
check(events[-1]=="COMPLETE","unfinished lab run")
capture=(lab/"relay.pcap").read_bytes()
check(len(capture)>1024 and b"CONTROL-PANIN" not in capture,"pcap")
check(any("delay 3ms" in s and "Sent" in s for s in events),"delay")
check(any("loss 0.5%" in s and "Sent" in s for s in events),"loss")
check(any("action drop" in s and "Sent" in s for s in events),"filter")
check((lab/"maintenance.log").read_text().count("republish complete")>=2,"republish")
hist = {r["message_id"]:r["text"] for r in rows(lab/"history.jsonl")}
observations = rows(lab/"observations.jsonl")
builds=[r for r in observations if r["metric"]=="build"]
nodes = {m[2]: int(m[1]) for line in events if (m:=re.match(r"node=(\d+) id=([0-9a-f]{64}) ",line))}
hops = lab/"hops" if (lab/"hops").is_dir() else lab
transit = {i:set(re.findall(r"^received TUNNEL_DATA id=([a-f0-9-]+)$",
                         (hops/f"node-{i}.log").read_text(encoding="utf-8"),re.M)) for i in nodes.values()}
check(len(nodes)==20 and len(transit)==20,"node inventory")
relays=[]
for obs in observations:
    value=obs["value"]
    if obs["metric"]=="message_ms":
        check(hist[obs["id"]]==f'CONTROL-PANIN-9f2ad7-{obs["case"]}-{obs["seed"]}-{obs["index"]}',obs)
        if obs["case"] in ("during-cut","after-cut"):
            switched=next(e for e in reversed(events) if e.startswith("SWITCHED "))
            relays=[nodes[k] for k in switched.split("relays=")[1].strip(",").split(",")]
        check(len(relays)==3 and len(set(relays))==3 and 0 not in relays and 19 not in relays,relays)
        check(all(obs["id"] in transit[i] for i in [*relays,0]),obs)
        data["ms/"+obs["case"]].append(value)
    elif obs["metric"]=="goodput_Bps":
        size=obs["size"]
        check(abs(value-size*1e9/obs["elapsed_ns"])<.001,obs)
        import random
        check(hashlib.sha256(random.Random(101+obs["index"]).randbytes(size)).hexdigest()==obs["sha256"],obs)
        data["MiB_s/"+str(size)].append(value/1048576)
        data["extra_percent/"+str(size)].append(100*(1-size/obs["tx_bytes"]))
        data["overhead_percent/"+str(size)].append(100*(1-4*size/obs["tx_bytes"]))
    elif obs["metric"]=="build":
        relays = [nodes[k] for k in obs["relays"].strip(",").split(",")]
        if obs is builds[0] or obs is builds[-1]:
            data["build_ms/control"].append(value)
        else:
            data["build_ms/"+obs["strategy"]].append(value)
for case,n in {"warm":30,"loss":30,"delay":30,"rating":150,"random":150}.items():
    check(len(data["ms/"+case])==n,case)
for size in ("65536","524288"):
    check(len(data["MiB_s/"+size])==5,size)

for i in range(1,6):
    path = base/f"recovery-{i}"
    times = json.loads((path/"timing.json").read_text())
    stream=rows(path/"events.jsonl")
    def stamps(prefix):
        return [r for r in stream if r["event"].startswith(prefix+" ")]
    killed, = stamps("SIGKILL")
    degraded, = stamps("DEGRADED")
    switched, = stamps("SWITCHED")
    old,second,third,new = stamps("ACTIVE")
    first,last = stamps("app_ack")
    _,resumed = stamps("send")
    check(old["ns"] < first["ns"] < killed["ns"] < degraded["ns"] < switched["ns"] <
          new["ns"] < resumed["ns"] < last["ns"],path)
    check(field(killed,"id") in field(old,"relays") and field(killed,"id") not in field(new,"relays"),path)
    check(field(old,"id")==field(degraded,"id")==field(first,"tunnel_id"),path)
    check(field(switched,"id")==field(last,"tunnel_id")!=field(old,"id"),path)
    check(len({field(r,"id") for r in (old,second,third,new)})==4,path)
    check([(r["message_id"],r["text"]) for r in rows(path/"history.jsonl")]==
          [(field(first,"message_id"),"before"),(field(last,"message_id"),"after")],path)
    for k,r in zip(("detection_ms","switch_ms","rebuilt_ms","confirmed_after_rebuild_ms"),
                   (degraded,switched,new,last)):
        check(times[k]==(r["ns"]-killed["ns"])/1e6,path)
        data[k].append(times[k])
    keeper=base/f"keeper-{i}"
    values=[re.search(r"^record_key=\w{64} owner=\w{64} sequence=\d+$",
            (keeper/(stage+".log")).read_text(),re.M)[0] for stage in
            ("find-before-failure","find-after-keeper-failure","find-value-after-bootstrap-failure")]
    check(len(set(values))==1 and "replicas=3/3" in (keeper/"publish.log").read_text(),keeper)
    check("found=true" in (keeper/"find-node-after-bootstrap-failure.log").read_text(),keeper)
historical = base.resolve() in {Path("evidence/final").resolve(),Path("evidence/clean").resolve()}
if historical:
    print("Historical data only. No proof of in-flight failure or delivery during the cut.")
else:
    from candidate import verify
    record=json.loads((lab/"candidate.json").read_text())
    verify(record)
    check(record["mode"]=="netem" and any("delay 120ms" in e for e in events),"candidate delay")
    cut,=[o for o in observations if o.get("case")=="during-cut"]
    restriction,=[s for s in events if s.startswith("restrict node=")]
    victim=int(restriction.split()[1].split("=")[1])
    port=restriction.split()[2].split("=")[1]
    add=events.index("tc filter add dev lo egress protocol ip flower ip_proto tcp dst_port "+port+" action drop")
    remove=events.index("tc qdisc del dev lo clsact")
    degraded=next(i for i,s in enumerate(events) if i>add and s.startswith("DEGRADED "))
    switch=next(i for i,s in enumerate(events) if i>degraded and s.startswith("SWITCHED "))
    send=events.index("send CONTROL-PANIN-9f2ad7-during-cut-106-0")
    ack=next(i for i,s in enumerate(events) if s.startswith("app_ack ") and cut["id"] in s)
    alive=events.index("restricted process alive after ACK")
    check(add<degraded<switch<send<ack<alive<remove and victim not in relays
          and field(events[ack],"tunnel_id")==field(events[switch],"id"),"delivery under filter")
    check(any("dst_port "+port in e and "action drop" in e and re.search(r"dropped [1-9]",e)
              for e in events[alive+1:remove]),"no packet drops before removal")
    check(cut["id"] not in transit[victim],"blocked hop used")
    print("Verified in-flight candidate failure and ACK under active packet filter.")
passes=re.findall(r"^PASS (\d+) ",(base/"defense.log").read_text(encoding="utf-8"),re.M)
check(sorted(map(int,passes))==list(range(1,17)),"defense checks")
check("100% tests passed" in (base/"ct.log").read_text(),"ctest")
check("OK" in (base/"units.log").read_text(),"python unit tests")

with (base/"summary.csv").open("w",newline="",encoding="utf-8") as file:
    writer=csv.writer(file)
    writer.writerow(["metric","n","min","max","median","mean","p95"])
    for k,v in sorted(data.items()):
        stats=[round(f(v),4) for f in (min,max,statistics.median,statistics.mean)]
        p95=round(statistics.quantiles(v,n=100,method="inclusive")[94],4) if len(v)>=20 else ""
        writer.writerow([k,len(v),*stats,p95])
svg=['<svg xmlns="http://www.w3.org/2000/svg" width="840" height="370" font-family="sans-serif" font-size="17">','<rect width="100%" height="100%" fill="white"/>']
for i,(title,keys) in enumerate([("Медиана холодного запуска, с",["cold_s/"+s for s in ("star","ring","tree","multi-seed")]),
                                ("Медиана доставки, мс",["ms/"+s for s in ("warm","delay","loss","random","rating")])]):
    x=20+415*i
    svg.append(f'<text x="{x}" y="35" font-weight="bold">{title}</text>')
    m=max(statistics.median(data[k]) for k in keys)
    for j,key in enumerate(keys):
        y=65+j*57
        v=statistics.median(data[key])
        svg.append(f'<text x="{x}" y="{y+17}">{key.split("/")[1]}</text><rect x="{x+100}" y="{y}" width="{205*v/m}" height="22" fill="#116c78"/><text x="{x+318}" y="{y+17}">{v:.2f}</text>')
(base/"summary.svg").write_text("".join(svg)+"</svg>",encoding="utf-8")
print("Verified 20 networks, 600 lookup traces, 10 files, hop logs, recovery, keeper and 16 defense checks.")
