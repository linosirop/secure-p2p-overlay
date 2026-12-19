"""Recompute the evidence from the original node output and k-buckets."""
import json
from pathlib import Path
import re
import statistics
import sys


def require(condition, context):
    if not condition:
        raise ValueError(context)


def audit(path):
    manifest = json.loads((path / "manifest.json").read_text())
    n, k = manifest["N"], manifest["k"]
    snapshots = []
    for name in ("before.json", "routing-snapshots.json"):
        tables = json.loads((path / name).read_text())
        ids = {t["node_id"] for t in tables}
        require(len(tables) == len(ids) == n, path)
        for t in tables:
            peers = [c["id"] for b in t["buckets"] for c in b["contacts"]]
            require(len(peers) == len(set(peers)) == t["total_contacts"], path)
            require(set(peers) <= ids - {t["node_id"]}, path)
            require(len(t["buckets"]) == 256 and all(len(b["contacts"]) <= k for b in t["buckets"]), path)
        count = sum(0 < t["total_contacts"] < n-1 for t in tables)
        require(5 * count >= 4 * n, path)
        snapshots.append(count)
    values = []
    for line in (path / "lookup-traces.jsonl").read_text().splitlines():
        trial = json.loads(line)
        if "initiator_index" not in trial:
            continue
        target = trial["target_node_id"]
        initial = set(trial["initial_contacts"])
        source = tables[trial["initiator_index"]]["node_id"]
        trace = trial["stdout"]
        replies = re.findall(r"^peer=([0-9a-f]{64}) round=(\d+) returned=([0-9a-f,]+)$", trace, re.M)
        peers = [p for p, _, _ in replies]
        reason = (path, trial["trial_id"])
        require(target in ids - initial - {source} and initial <= ids - {source}, reason)
        require(trial["returncode"] == 0 and len(peers) == len(set(peers)) == trial["rpc_count"], reason)
        require(peers and peers[0] in initial and target in peers, reason)
        rounds = {p:int(r) for p,r,_ in replies}
        for peer, r, _ in replies:
            require(peer in initial or any(int(prev) < int(r) and peer in returned.split(",")
                                          for _, prev, returned in replies), reason)
        require(rounds[target] > 1 and f"contact={target} endpoint=" in trace, reason)
        require(f"lookup target={target} rpc_count={len(peers)} iterations={max(rounds.values())} "
                f"contacts={trial['contacts']} found=true" in trace, reason)
        values.append((len(peers), max(rounds.values()), trial["elapsed_ms"]))
    require(len(values) >= 30, path)
    return values, min(snapshots)


if __name__ == "__main__":
    for scheme in (("star", "ring", "tree", "multi-seed") if (Path(sys.argv[1]) / "tree").exists() else ("star", "ring")):
        paths = sorted((Path(sys.argv[1]) / scheme).glob("trial-*"))
        require(len(paths) == 5, scheme)
        results = [audit(path) for path in paths]
        rpc, rounds, ms = zip(*(v for values, _ in results for v in values))
        print(scheme, "n", len(ms), "min_nonfull", min(n for _, n in results),
              "rpc_min_max", min(rpc), max(rpc), "rounds_min_max", min(rounds), max(rounds),
              "median_ms", round(statistics.median(ms), 2))
