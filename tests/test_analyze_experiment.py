import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "analyze_experiment.py"
SPEC = importlib.util.spec_from_file_location("analyze_experiment", SCRIPT)
analyzer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(analyzer)


class ExperimentAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        manifest = {
            "commit": "test-fixture", "config_sha256": "a" * 64, "seed": 7,
            "started_at_utc": "2026-12-02T00:00:00Z", "clock": "UTC", "N": 21,
            "k": 4, "alpha": 3, "R": 3, "timeouts": {"rpc_seconds": 2},
            "bootstrap_scheme": "star", "underlay": "loopback",
        }
        (self.root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        rows = ["trial_id,scenario,metric,value,unit,timestamp_utc"]
        rows.extend(f"trial-{i},lookup,duration_ms,{i},ms,2026-12-02T00:00:00Z" for i in range(1, 21))
        (self.root / "observations.csv").write_text("\n".join(rows) + "\n", encoding="utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def test_summarizes_raw_observations_and_emits_svg(self):
        previous = sys.argv
        sys.argv = [str(SCRIPT), str(self.root / "manifest.json"), str(self.root / "observations.csv")]
        try:
            analyzer.main()
        finally:
            sys.argv = previous
        result = json.loads((self.root / "analysis" / "summary.json").read_text(encoding="utf-8"))
        group = result["groups"][0]
        self.assertEqual(group["n"], 20)
        self.assertEqual(group["min"], 1)
        self.assertEqual(group["max"], 20)
        self.assertEqual(group["median"], 10.5)
        self.assertIsNotNone(group["p95"])
        self.assertTrue(list((self.root / "analysis").glob("*.svg")))

    def test_p95_is_omitted_for_small_samples(self):
        self.assertIsNone(analyzer.percentile95(list(range(19))))

    def test_rejects_non_utc_timestamp(self):
        with self.assertRaises(SystemExit):
            analyzer.check_utc("2026-12-02T03:00:00+03:00", "fixture")


if __name__ == "__main__":
    unittest.main()
