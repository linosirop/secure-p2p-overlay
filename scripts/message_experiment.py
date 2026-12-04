#!/usr/bin/env python3
"""Measure repeated end-to-end tunnel deliveries and preserve raw observations."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import re
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


CSV_FIELDS = ("trial_id", "scenario", "metric", "value", "unit", "timestamp_utc")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def available_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def run_cli(node: Path, config: Path, *args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(node), str(config), *args], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False)


def wait_ready(process: subprocess.Popen[bytes], log_path: Path) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"node exited with {process.returncode}; see {log_path}")
        if log_path.is_file() and "listening on" in log_path.read_text(encoding="utf-8", errors="replace"):
            return
        time.sleep(0.05)
    raise TimeoutError(f"node did not become ready; see {log_path}")


def append(writer: csv.DictWriter, trial: str, metric: str, value: int | float, unit: str) -> None:
    writer.writerow({"trial_id": trial, "scenario": "message", "metric": metric,
                     "value": value, "unit": unit, "timestamp_utc": utc_now()})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node", type=Path, default=Path("build/overlay_node"))
    parser.add_argument("--config", type=Path, default=Path("configs/node-a.json"))
    parser.add_argument("--messages", type=int, default=30)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.messages < 30:
        parser.error("--messages must be at least 30")
    node = args.node.resolve()
    base_config_path = args.config.resolve()
    if not node.is_file():
        parser.error(f"node binary not found: {node}")
    if not base_config_path.is_file():
        parser.error(f"base config not found: {base_config_path}")
    output = args.output.resolve() if args.output else Path("results") / (
        f"messages-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}")
    output.mkdir(parents=True, exist_ok=False)
    base_config = json.loads(base_config_path.read_text(encoding="utf-8"))
    names = list("abcdefgh")
    configs: dict[str, Path] = {}
    ports: dict[str, int] = {}
    for name in names:
        config = dict(base_config)
        ports[name] = available_port()
        config["port"] = ports[name]
        config["state_dir"] = str((output / "state" / name).resolve())
        path = output / "configs" / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        configs[name] = path

    config_blob = json.dumps([json.loads(path.read_text(encoding="utf-8"))
                              for path in configs.values()], sort_keys=True,
                             separators=(",", ":")).encode()
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    manifest = {
        "commit": commit,
        "config_sha256": hashlib.sha256(config_blob).hexdigest(),
        "seed": random.SystemRandom().randrange(1 << 30),
        "started_at_utc": utc_now(),
        "clock": "time.perf_counter; UTC wall clock for event timestamps",
        "N": len(names), "k": int(base_config["k_bucket_size"]),
        "alpha": int(base_config["alpha"]), "R": int(base_config["replication_factor"]),
        "timeouts": {"rpc_seconds": float(base_config["timeout_seconds"]), "process_seconds": 60},
        "bootstrap_scheme": "fixed-relay-route",
        "underlay": "127.0.0.1 loopback, one host",
        "tools": {"python": sys.version.split()[0], "node_binary": str(node),
                  "node_binary_sha256": hashlib.sha256(node.read_bytes()).hexdigest()},
        "message_count": args.messages,
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    processes: dict[str, subprocess.Popen[bytes]] = {}
    handles = []
    try:
        (output / "logs").mkdir()
        for name in names:
            handle = (output / "logs" / f"{name}.log").open("wb")
            handles.append(handle)
            processes[name] = subprocess.Popen([str(node), str(configs[name]), "serve"],
                                               stdout=handle, stderr=subprocess.STDOUT)
        for name in names:
            wait_ready(processes[name], output / "logs" / f"{name}.log")

        route = {"relays": [str(configs[name]) for name in "bcd"],
                 "fallback_relays": [str(configs[name]) for name in "fgh"],
                 "destination": str(configs["e"]), "ttl_seconds": 300}
        route_path = output / "route.json"
        route_path.write_text(json.dumps(route) + "\n", encoding="utf-8")
        build = run_cli(node, configs["a"], "build-tunnel", str(route_path))
        if build.returncode != 0:
            raise RuntimeError(f"tunnel build failed: {build.stderr.strip()}")
        tunnel_match = re.search(r"tunnel_id=([0-9a-f-]{36}) state=active", build.stdout)
        if not tunnel_match:
            raise RuntimeError(f"active tunnel was not reported: {build.stdout}")
        tunnel_id = tunnel_match.group(1)

        observations = output / "observations.csv"
        traces = output / "traces.jsonl"
        with observations.open("w", newline="", encoding="utf-8") as raw, \
                traces.open("w", encoding="utf-8") as trace_file:
            writer = csv.DictWriter(raw, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for index in range(args.messages):
                message = f"coursework-message-{index:03d}"
                started = time.perf_counter()
                result = run_cli(node, configs["a"], "tunnel-send", str(route_path), tunnel_id, message)
                elapsed_ms = (time.perf_counter() - started) * 1000
                delivered = result.returncode == 0 and "delivered=true" in result.stdout
                trial = f"message-{index + 1:03d}"
                append(writer, trial, "success", int(delivered), "bool")
                append(writer, trial, "duration", elapsed_ms, "ms")
                append(writer, trial, "bytes", len(message.encode("utf-8")), "bytes")
                trace_file.write(json.dumps({"trial_id": trial, "message": message,
                    "returncode": result.returncode, "delivered": delivered,
                    "elapsed_ms": elapsed_ms, "stdout": result.stdout,
                    "stderr": result.stderr}, ensure_ascii=False) + "\n")
                if not delivered:
                    raise RuntimeError(f"message delivery failed for {trial}: {result.stderr.strip()}")
        close = run_cli(node, configs["a"], "tunnel-close", str(configs["b"]), tunnel_id)
        if close.returncode != 0:
            raise RuntimeError(f"tunnel close failed: {close.stderr.strip()}")
        print(f"Message experiment passed: {args.messages} end-to-end deliveries; data: {output}")
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.terminate()
        for process in processes.values():
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        for handle in handles:
            handle.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
