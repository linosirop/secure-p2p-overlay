#!/usr/bin/env python3
"""Validate a run manifest and summarize immutable raw experiment CSV data."""

from __future__ import annotations

import csv
import json
import math
import statistics
import string
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape


MANIFEST_FIELDS = {
    "commit", "config_sha256", "seed", "started_at_utc", "clock", "N", "k",
    "alpha", "R", "timeouts", "bootstrap_scheme", "underlay",
}
CSV_FIELDS = {"trial_id", "scenario", "metric", "value", "unit", "timestamp_utc"}


def fail(message: str) -> None:
    raise SystemExit(message)


def check_utc(value: str, where: str) -> None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError):
        fail(f"{where}: expected ISO-8601 UTC timestamp")
    if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
        fail(f"{where}: timestamp must be UTC")


def load_inputs(manifest_path: Path, csv_path: Path):
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    missing = sorted(MANIFEST_FIELDS - manifest.keys())
    if missing:
        fail("manifest missing fields: " + ", ".join(missing))
    check_utc(manifest["started_at_utc"], "manifest.started_at_utc")
    digest = manifest["config_sha256"]
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in string.hexdigits for c in digest):
        fail("manifest.config_sha256 must contain a SHA-256 hex digest")
    for field in ("N", "k", "alpha", "R", "seed"):
        if not isinstance(manifest[field], int) or isinstance(manifest[field], bool) or manifest[field] < 0:
            fail(f"manifest.{field} must be a non-negative integer")
    for field in ("timeouts", "underlay"):
        if not isinstance(manifest[field], (dict, str)):
            fail(f"manifest.{field} must be an object or string")

    groups = defaultdict(list)
    with csv_path.open(newline="", encoding="utf-8-sig") as source:
        reader = csv.DictReader(source)
        missing_columns = sorted(CSV_FIELDS - set(reader.fieldnames or []))
        if missing_columns:
            fail("CSV missing columns: " + ", ".join(missing_columns))
        for line, row in enumerate(reader, 2):
            if not all(row[name] for name in CSV_FIELDS):
                fail(f"CSV row {line}: empty required field")
            check_utc(row["timestamp_utc"], f"CSV row {line}.timestamp_utc")
            try:
                value = float(row["value"])
            except ValueError:
                fail(f"CSV row {line}: value is not numeric")
            if not math.isfinite(value):
                fail(f"CSV row {line}: value must be finite")
            groups[(row["scenario"], row["metric"], row["unit"])].append(value)
    if not groups:
        fail("CSV has a header but no raw observations")
    return manifest, groups


def percentile95(values: list[float]) -> float | None:
    if len(values) < 20:
        return None
    ordered = sorted(values)
    rank = 0.95 * (len(ordered) - 1)
    low, high = math.floor(rank), math.ceil(rank)
    if low == high:
        return ordered[low]
    return ordered[low] + (ordered[high] - ordered[low]) * (rank - low)


def make_svg(path: Path, label: str, values: list[float], unit: str) -> None:
    width, height = 720, 300
    left, right, top, bottom = 90, 30, 55, 55
    low, high = min(values), max(values)
    span = high - low or max(abs(low) * 0.1, 1.0)
    x0, x1 = left, width - right
    y = lambda value: height - bottom - (value - low) / span * (height - top - bottom)
    avg, med = statistics.mean(values), statistics.median(values)
    body = [
        f'<text x="{left}" y="28" font-size="16">{escape(label)} (n={len(values)})</text>',
        f'<line x1="{x0}" y1="{y(low)}" x2="{x1}" y2="{y(low)}" stroke="#94a3b8"/>',
        f'<text x="8" y="{y(low)+4}" font-size="12">min {low:.4g}</text>',
        f'<line x1="{x0}" y1="{y(high)}" x2="{x1}" y2="{y(high)}" stroke="#94a3b8"/>',
        f'<text x="8" y="{y(high)+4}" font-size="12">max {high:.4g}</text>',
        f'<line x1="{x0}" y1="{y(avg)}" x2="{x1}" y2="{y(avg)}" stroke="#2563eb" stroke-width="3"/>',
        f'<text x="{x1-100}" y="{y(avg)-8}" font-size="12" fill="#1d4ed8">mean {avg:.4g}</text>',
        f'<line x1="{x0}" y1="{y(med)}" x2="{x1}" y2="{y(med)}" stroke="#dc2626" stroke-dasharray="6 4"/>',
        f'<text x="{x0+4}" y="{y(med)+16}" font-size="12" fill="#b91c1c">median {med:.4g}</text>',
        f'<text x="{x1}" y="{height-18}" text-anchor="end" font-size="12">{escape(unit)}</text>',
    ]
    path.write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">\n' + "\n".join(body) + "\n</svg>\n", encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 3:
        fail("Usage: python3 scripts/analyze_experiment.py RUN/manifest.json RUN/observations.csv")
    manifest_path, csv_path = map(Path, sys.argv[1:])
    manifest, groups = load_inputs(manifest_path, csv_path)
    output = csv_path.parent / "analysis"
    output.mkdir(parents=True, exist_ok=True)
    summaries = []
    for (scenario, metric, unit), values in sorted(groups.items()):
        result = {
            "scenario": scenario, "metric": metric, "unit": unit, "n": len(values),
            "min": min(values), "max": max(values), "median": statistics.median(values),
            "mean": statistics.mean(values), "p95": percentile95(values),
        }
        summaries.append(result)
        safe = "_".join("".join(c if c.isalnum() or c in "-_." else "_" for c in part) for part in (scenario, metric))
        make_svg(output / f"{safe}.svg", f"{scenario}: {metric}", values, unit)
    (output / "summary.json").write_text(json.dumps({"manifest": manifest, "groups": summaries}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with (output / "summary.csv").open("w", newline="", encoding="utf-8") as target:
        writer = csv.DictWriter(target, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    print(f"Analyzed {sum(map(len, groups.values()))} raw observations in {len(groups)} groups")
    print(f"Results: {output}")


if __name__ == "__main__":
    main()
