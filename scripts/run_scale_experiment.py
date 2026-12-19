#!/usr/bin/env python3
"""Run reproducible star/ring DHT lookup trials and save raw data."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import random
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


CSV_FIELDS = ("trial_id", "scenario", "metric", "value", "unit", "timestamp_utc")
NODES_DEFAULT = 20
LOOKUPS_DEFAULT = 30
SEED_DEFAULT = 20261202


def revision():
    root = Path(__file__).resolve().parents[1]
    archive = root / "REVISION"
    if archive.is_file():
        value = archive.read_text().strip()
        if re.fullmatch(r"[a-f0-9]{40}", value):
            return value
    if (root / ".git").exists():
        return subprocess.check_output(["git", "-c", "safe.directory="+str(root),
                                        "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
    return "unversioned"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_cli(node: Path, config: Path, *args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(node), str(config), *args], text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=timeout, check=False,
    )


def wait_ready(process: subprocess.Popen[bytes], log_path: Path, timeout: float = 15) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"node exited with {process.returncode}; see {log_path}")
        try:
            if "listening on" in log_path.read_text(encoding="utf-8", errors="replace"):
                return
        except FileNotFoundError:
            pass
        time.sleep(0.05)
    raise TimeoutError(f"node did not become ready; see {log_path}")


def append_observation(writer: csv.DictWriter, trial: str, scenario: str,
                       metric: str, value: int | float, unit: str) -> None:
    writer.writerow({"trial_id": trial, "scenario": scenario, "metric": metric,
                     "value": value, "unit": unit, "timestamp_utc": utc_now()})


def version_line(command: str) -> str:
    try:
        result = subprocess.run([command, "--version"], text=True, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=5, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    return result.stdout.splitlines()[0] if result.stdout.splitlines() else "unavailable"


def load_routing_snapshots(config_paths: list[Path], nodes: int) -> list[dict]:
    snapshots = []
    for config_path in config_paths:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        snapshot_path = Path(config["state_dir"]) / "routing-state.json"
        if not snapshot_path.is_file():
            raise RuntimeError(f"routing snapshot missing: {snapshot_path}")
        snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
        buckets = snapshot.get("buckets")
        if not isinstance(buckets, list) or len(buckets) != 256:
            raise RuntimeError(f"invalid routing snapshot: {snapshot_path}")
        total = snapshot.get("total_contacts")
        if not isinstance(total, int) or total < 0 or total > nodes - 1:
            raise RuntimeError(f"routing table is not bounded for {snapshot_path}: {total}")
        snapshots.append(snapshot)
    eligible = sum(snapshot["total_contacts"] < nodes - 1 for snapshot in snapshots)
    if eligible < (nodes * 4 + 4) // 5:
        raise RuntimeError("fewer than 80% of routing tables satisfy the non-degeneracy bound")
    return snapshots


def run_topology(node: Path, base_config: dict, run_dir: Path, scheme: str,
                 nodes: int, lookups: int, seed: int) -> None:
    run_dir.mkdir(parents=True, exist_ok=False)
    rng = random.Random(seed)
    rpc_timeout = float(base_config.get("experiment_timeout_seconds", 10))
    config_paths: list[Path] = []
    ports: list[int] = []
    (run_dir / "logs").mkdir(parents=True)
    for index in range(nodes):
        name = f"node-{index:02d}"
        config = dict(base_config)
        config["port"] = available_port()
        while config["port"] in ports:
            config["port"] = available_port()
        config["state_dir"] = str((run_dir / "state" / name).resolve())
        config["timeout_seconds"] = rpc_timeout
        path = run_dir / "configs" / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        ports.append(config["port"])
        config_paths.append(path)

    configs_blob = json.dumps([json.loads(path.read_text(encoding="utf-8")) for path in config_paths],
                              sort_keys=True, separators=(",", ":")).encode()
    (run_dir / "effective-configs.json").write_bytes(configs_blob)
    commit = revision()
    manifest = {
        "commit": commit,
        "config_sha256": hashlib.sha256(configs_blob).hexdigest(),
        "seed": seed,
        "started_at_utc": utc_now(),
        "clock": "time.perf_counter; UTC wall clock for event timestamps",
        "N": nodes,
        "k": int(base_config["k_bucket_size"]),
        "alpha": int(base_config["alpha"]),
        "R": int(base_config["replication_factor"]),
        "timeouts": {"rpc_seconds": rpc_timeout, "process_seconds": 60},
        "bootstrap_scheme": scheme,
        "underlay": "127.0.0.1 loopback, one host",
        "tools": {"python": sys.version.split()[0], "cmake": version_line("cmake"),
                  "cxx": version_line("c++"), "node_binary": str(node),
                  "node_binary_sha256": hashlib.sha256(node.read_bytes()).hexdigest()},
        "seed_policy": "seed selects eligible real node pairs; node identities use OS randomness",
        "routing_snapshot": "state_dir/routing-state.json with all 256 k-buckets",
    }
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    cold_start = time.perf_counter()
    processes: list[subprocess.Popen[bytes]] = []
    log_handles = []
    try:
        for index, config_path in enumerate(config_paths):
            log_handle = (run_dir / "logs" / f"node-{index:02d}.log").open("wb")
            log_handles.append(log_handle)
            process = subprocess.Popen([str(node), str(config_path), "serve"],
                                       stdout=log_handle, stderr=subprocess.STDOUT)
            processes.append(process)
        for index, process in enumerate(processes):
            wait_ready(process, run_dir / "logs" / f"node-{index:02d}.log")

        identities: list[str] = []
        for config_path in config_paths:
            result = run_cli(node, config_path, "id")
            if result.returncode != 0:
                raise RuntimeError(f"id command failed: {result.stderr.strip()}")
            identities.append(result.stdout.strip())

        observations_path = run_dir / "observations.csv"
        trace_path = run_dir / "lookup-traces.jsonl"
        with observations_path.open("w", newline="", encoding="utf-8") as raw, \
                trace_path.open("w", encoding="utf-8") as traces:
            writer = csv.DictWriter(raw, fieldnames=CSV_FIELDS)
            writer.writeheader()
            edges = []
            for i in range(1, nodes):
                seeds = {"star": [0], "ring": [i-1], "tree": [(i-1)//2],
                         "multi-seed": list(range(min(i, 3)))}[scheme]
                edges.extend((i, j) for j in seeds)
            if scheme == "ring":
                edges.append((0, nodes-1))
            (run_dir / "edges.json").write_text(json.dumps(edges))
            for index, bootstrap in edges:
                started = time.perf_counter()
                result = run_cli(node, config_paths[index], "find-node", str(ports[bootstrap]), identities[index])
                elapsed_ms = (time.perf_counter() - started) * 1000
                match = re.search(r"rpc_count=(\d+) iterations=(\d+) contacts=(\d+) found=(true|false)", result.stdout)
                success = result.returncode == 0 and match is not None and int(match.group(3)) > 0
                trial = f"seed-{seed}-join-{index:02d}-{bootstrap:02d}"
                append_observation(writer, trial, f"join_{scheme}", "success", int(success), "bool")
                append_observation(writer, trial, f"join_{scheme}", "duration", elapsed_ms, "ms")
                if match:
                    append_observation(writer, trial, f"join_{scheme}", "rpc_count", int(match.group(1)), "rpc")
                    append_observation(writer, trial, f"join_{scheme}", "iterations", int(match.group(2)), "round")
                    append_observation(writer, trial, f"join_{scheme}", "contacts", int(match.group(3)), "contacts")
                    append_observation(writer, trial, f"join_{scheme}", "found", int(match.group(4) == "true"), "bool")
                traces.write(json.dumps({"trial_id": trial, "bootstrap_index": bootstrap,
                    "node_index": index, "target_node_id": identities[index], "returncode": result.returncode,
                    "stdout": result.stdout, "stderr": result.stderr}, ensure_ascii=False) + "\n")

                if not success:
                    raise RuntimeError(f"join failed: {result.stderr}")

            controls = [(i, (i + nodes//2) % nodes) for i in range(nodes)]
            previous = None
            with (run_dir / "convergence.jsonl").open("w") as log:
                for step in range(10):
                    checks = []
                    for i, j in controls:
                        target = identities[j]
                        r = run_cli(node, config_paths[i], "find-node", "auto", target)
                        ok = r.returncode == 0 and "found=true" in r.stdout and f"contact={target} endpoint=" in r.stdout
                        checks.append(dict(source=identities[i], target=target, ok=ok, stdout=r.stdout, stderr=r.stderr))
                    total = sum(t["total_contacts"] for t in load_routing_snapshots(config_paths, nodes))
                    rate = sum(q["ok"] for q in checks) / nodes
                    elapsed = time.perf_counter() - cold_start
                    stable = bool(previous and min(previous[0], rate) >= .95 and
                                  abs(total - previous[1]) <= .10 * previous[1])
                    print(json.dumps(dict(step=step, elapsed=elapsed, checks=checks, total=total,
                                          rate=rate, stable=stable)), file=log, flush=True)
                    if stable:
                        append_observation(writer, f"seed-{seed}", f"cold_{scheme}", "duration", elapsed, "s")
                        break
                    previous = rate, total
                else:
                    raise RuntimeError("convergence criterion not reached")
            snapshots = load_routing_snapshots(config_paths, nodes)
            (run_dir / "before.json").write_text(json.dumps(snapshots))
            failures = []
            seen_pairs = set()
            for lookup_index in range(lookups):
                before = load_routing_snapshots(config_paths, nodes)
                pairs = []
                for i, snap in enumerate(before):
                    known = {c["id"] for bucket in snap["buckets"] for c in bucket["contacts"]}
                    if known:
                        pairs.extend((i, t) for t in identities if t != identities[i] and t not in known)
                if not pairs:
                    raise RuntimeError("no eligible real targets")
                initiator, target = rng.choice([pair for pair in pairs if pair not in seen_pairs] or pairs)
                seen_pairs.add((initiator, target))
                table = before[initiator]
                initial = [c["id"] for bucket in table["buckets"] for c in bucket["contacts"]]
                started = time.perf_counter()
                result = run_cli(node, config_paths[initiator], "find-node", "auto", target)
                elapsed_ms = (time.perf_counter() - started) * 1000
                match = re.search(
                    r"lookup target=[0-9a-f]{64} rpc_count=(\d+) iterations=(\d+) "
                    r"contacts=(\d+) found=(true|false)", result.stdout)
                rpc_count = int(match.group(1)) if match else 0
                iterations = int(match.group(2)) if match else 0
                contacts = int(match.group(3)) if match else 0
                found = match.group(4) == "true" if match else False
                responses = re.findall(r"^peer=(\w+) round=(\d+) returned=([0-9a-f,]+)", result.stdout, re.M)
                peers = [peer for peer, _, _ in responses]
                learned = any(peer != target and target in returned.split(",")
                              and any(p == target and int(r) > int(round_no) for p,r,_ in responses)
                              for peer,round_no,returned in responses)
                success = (result.returncode == 0 and found and target not in initial and learned
                           and rpc_count == len(peers) == len(set(peers)) and peers[0] in initial
                           and f"contact={target} endpoint=" in result.stdout)
                if not success:
                    failures.append(lookup_index)
                trial = f"seed-{seed}-lookup-{lookup_index:03d}"
                append_observation(writer, trial, f"lookup_{scheme}", "success", int(success), "bool")
                append_observation(writer, trial, f"lookup_{scheme}", "rpc_count", rpc_count, "rpc")
                append_observation(writer, trial, f"lookup_{scheme}", "iterations", iterations, "round")
                append_observation(writer, trial, f"lookup_{scheme}", "contacts", contacts, "contacts")
                append_observation(writer, trial, f"lookup_{scheme}", "found", int(found), "bool")
                append_observation(writer, trial, f"lookup_{scheme}", "duration", elapsed_ms, "ms")
                append_observation(writer, trial, f"lookup_{scheme}", "multi_hop", int(learned), "bool")
                traces.write(json.dumps({"trial_id": trial, "initiator_index": initiator,
                    "initiator_id": identities[initiator], "initial_contacts": initial, "queried": peers, "target_node_id": target, "returncode": result.returncode,
                    "rpc_count": rpc_count, "contacts": contacts, "elapsed_ms": elapsed_ms,
                    "iterations": iterations, "found": found,
                    "stdout": result.stdout, "stderr": result.stderr}, ensure_ascii=False) + "\n")
            snapshots = load_routing_snapshots(config_paths, nodes)
            snapshot_trial = f"seed-{seed}-routing"
            for snapshot in snapshots:
                append_observation(writer, snapshot_trial, f"routing_{scheme}",
                                   "contacts", snapshot["total_contacts"], "contacts")
            (run_dir / "routing-snapshots.json").write_text(
                json.dumps(snapshots, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if failures:
            raise RuntimeError(f"{scheme}: failed real-target lookups {failures}, traces in {run_dir}")
        print(f"{scheme}: {nodes} nodes, {lookups} real-target lookups; data: {run_dir}")
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
        for process in processes:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        for handle in log_handles:
            handle.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, default=Path("build/overlay_node"))
    parser.add_argument("--config", type=Path, default=Path("configs/node-a.json"))
    parser.add_argument("--output", type=Path)
    parser.add_argument("--nodes", type=int, default=NODES_DEFAULT)
    parser.add_argument("--lookups", type=int, default=LOOKUPS_DEFAULT)
    parser.add_argument("--seed", type=int, default=SEED_DEFAULT)
    parser.add_argument("--repetitions", type=int, default=1)
    args = parser.parse_args()
    if not 12 <= args.nodes <= 21:
        parser.error("--nodes must be between 12 and 21")
    if args.lookups < 1:
        parser.error("--lookups must be positive")
    if not 1 <= args.repetitions <= 20:
        parser.error("--repetitions must be between 1 and 20")
    node = args.node.resolve()
    config_path = args.config.resolve()
    if not node.is_file():
        parser.error(f"node binary not found: {node}")
    if not config_path.is_file():
        parser.error(f"base config not found: {config_path}")
    output = args.output.resolve() if args.output else Path("results") / f"scale-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    output.mkdir(parents=True, exist_ok=False)
    base_config = json.loads(config_path.read_text(encoding="utf-8"))
    for scheme in ("star", "ring", "tree", "multi-seed"):
        scheme_dir = output / scheme
        scheme_dir.mkdir()
        combined_rows: list[dict[str, str]] = []
        trial_manifests = []
        for repetition in range(args.repetitions):
            seed = args.seed + repetition
            trial_dir = scheme_dir / f"trial-{repetition + 1:02d}"
            run_topology(node, base_config, trial_dir, scheme, args.nodes, args.lookups, seed)
            trial_manifests.append(json.loads((trial_dir / "manifest.json").read_text(encoding="utf-8")))
            with (trial_dir / "observations.csv").open(newline="", encoding="utf-8") as source:
                combined_rows.extend(csv.DictReader(source))
        with (scheme_dir / "observations.csv").open("w", newline="", encoding="utf-8") as target:
            writer = csv.DictWriter(target, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(combined_rows)
        combined_manifest = dict(trial_manifests[0])
        combined_manifest["config_sha256"] = hashlib.sha256(
            "".join(item["config_sha256"] for item in trial_manifests).encode()
        ).hexdigest()
        combined_manifest["seed"] = args.seed
        combined_manifest["repetitions"] = args.repetitions
        combined_manifest["trial_manifests"] = [
            {"seed": item["seed"], "started_at_utc": item["started_at_utc"],
             "config_sha256": item["config_sha256"], "node_binary_sha256": item["tools"]["node_binary_sha256"]}
            for item in trial_manifests
        ]
        (scheme_dir / "manifest.json").write_text(json.dumps(combined_manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Raw experiment data saved to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


