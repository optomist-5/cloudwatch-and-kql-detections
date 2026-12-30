import unittest
from pathlib import Path
from scripts.check_cloudwatch_alarms import check_alarm_file
from scripts.test_kql_logic_offline import run_stream
from honeypot_triage.classify_event import classify_decoy_hit


class TestDetectionsRepo(unittest.TestCase):
    def test_cloudwatch_checker(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "sample_cloudwatch_alarms.json"
        flagged = check_alarm_file(fixture)
        self.assertIn("prod-api-cpu-spike-noisy", flagged)
        self.assertIn("waf-4xx-burst-unowned", flagged)
        self.assertNotIn("secops-iam-root-activity-tuned", flagged)

    def test_kql_sample_stream(self):
        fixture = Path(__file__).resolve().parents[1] / "fixtures" / "sample_log_stream.jsonl"
        alerts, skipped = run_stream(fixture)
        self.assertEqual(len(alerts), 3)
        self.assertEqual(skipped, 3)

    def test_honeypot_buckets(self):
        sample = {
            "timestamp_utc": "2026-12-29T18:00:00Z",
            "sensor_zone": "dmz-isolated",
            "source_scope": "external",
            "src_ip": "198.51.100.77",
            "protocol": "ssh",
            "attck_technique": "T1110",
            "attempts_15m": 1,
            "seen_in_idp_logs": False,
        }
        self.assertEqual(classify_decoy_hit(sample), "suppress")
        self.assertEqual(classify_decoy_hit({**sample, "attempts_15m": 30}), "enrich")
        self.assertEqual(classify_decoy_hit({**sample, "source_scope": "internal"}), "escalate")


if __name__ == "__main__":
    unittest.main()
