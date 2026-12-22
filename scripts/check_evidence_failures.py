"""Run from the repo root. Change temporary copies only and require audit rejection."""
from pathlib import Path
import tempfile,sys,json,shutil,subprocess,re
root=Path(sys.argv[1]) if len(sys.argv)>1 else Path("evidence/release")
Path("results").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="results") as tmp:
    sample=Path(tmp)/"run"
    shutil.copytree(root,sample)
    def audit(reason,should_pass=False):
        result=subprocess.run([sys.executable,"-X","utf8","scripts/verify_final.py",str(sample)],capture_output=True,text=True)
        if (result.returncode==0)!=should_pass or (not should_pass and "ValueError:" not in result.stderr and "RuntimeError:" not in result.stderr):
            raise RuntimeError(reason+result.stderr[-300:])
        print(reason, "accepted" if not result.returncode else "rejected",flush=True)
    audit("control",True)
    p=sample/"lab/candidate.json"
    initial=p.read_text()
    for change in ("target known","early kill","no response","no failure"):
        record=json.loads(initial)
        if change=="target known":record["initial"].append(record["ids"]["d"])
        if change=="early kill":record["kill"]=record["start"]-1
        if change=="no response":record["stdout"]=record["stdout"].replace("found=true","found=false")
        if change=="no failure":record["stderr"]=""
        p.write_text(json.dumps(record))
        audit(change)
    p.write_text(initial)
    p=sample/"lab/events.jsonl"
    initial=p.read_text()
    for change in ("premature removal","no drops","wrong tunnel"):
        rows=list(map(json.loads,initial.splitlines()))
        if change=="premature removal":
            removal=rows.pop(next(i for i,r in enumerate(rows) if r["event"]=="tc qdisc del dev lo clsact"))
            rows.insert(next(i for i,r in enumerate(rows) if "during-cut" in r["event"]),removal)
        if change=="no drops":
            for r in rows:
                if "action drop" in r["event"]:
                    r["event"]=re.sub(r"dropped \d+","dropped 0",r["event"])
        if change=="wrong tunnel":
            ack=next(r for r in reversed(rows) if r["event"].startswith("app_ack "))
            ack["event"]=ack["event"].replace("tunnel_id=","tunnel_id=wrong")
        p.write_text("\n".join(map(json.dumps,rows)))
        audit(change)
