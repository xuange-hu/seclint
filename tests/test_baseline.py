"""A baseline is the difference between a demo and something CI can adopt."""

import json
import tempfile
import unittest
from pathlib import Path

from seclint import baseline


def result(rule, uri, line, message, level="error"):
    return {
        "ruleId": rule,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line},
                }
            }
        ],
    }


def document(*results):
    return {"version": "2.1.0", "runs": [{"results": list(results)}]}


class Fingerprint(unittest.TestCase):
    def test_same_finding_on_a_new_line_keeps_its_id(self):
        first = result("R1", "a/Dockerfile", 4, "literal secret")
        moved = result("R1", "a/Dockerfile", 40, "literal secret")
        self.assertEqual(baseline.fingerprint(first), baseline.fingerprint(moved))

    def test_different_file_or_rule_changes_the_id(self):
        base = baseline.fingerprint(result("R1", "a/Dockerfile", 4, "x"))
        self.assertNotEqual(base, baseline.fingerprint(result("R1", "b/Dockerfile", 4, "x")))
        self.assertNotEqual(base, baseline.fingerprint(result("R2", "a/Dockerfile", 4, "x")))

    def test_message_case_and_padding_are_ignored(self):
        self.assertEqual(
            baseline.fingerprint(result("R1", "a", 1, "Secret  Found ")),
            baseline.fingerprint(result("R1", "a", 1, "secret found")),
        )

    def test_time_relative_counts_do_not_change_the_id(self):
        """A baseline written on Monday must survive the Tuesday run."""
        monday = result(
            "TLS020", "a/soon.pem", 1,
            "The certificate has expired: notAfter=260626000000Z (2026-06-26T00:00:00+00:00), 173 days ago",
        )
        tuesday = result(
            "TLS020", "a/soon.pem", 3,
            "The certificate has expired: notAfter=260626000000Z (2026-06-26T00:00:00+00:00), 174 days ago",
        )
        self.assertEqual(baseline.fingerprint(monday), baseline.fingerprint(tuesday))

    def test_other_numbers_still_distinguish(self):
        one = result("R1", "a/.env", 2, "Database password assignment (entropy=2.81)")
        two = result("R1", "a/.env", 2, "Database password assignment (entropy=3.68)")
        self.assertNotEqual(baseline.fingerprint(one), baseline.fingerprint(two))

    def test_old_baseline_format_is_migrated_not_fatal(self):
        """A v1 baseline from seclint 0.13.0 must keep working after upgrading."""
        old_result = result("R1", "a/Dockerfile", 2, "cert expires 173 days ago")
        v1_blob = "R1|a/Dockerfile|cert expires 173 days ago"
        import hashlib
        v1_fp = hashlib.sha1(v1_blob.encode("utf-8")).hexdigest()[:16]
        with tempfile.TemporaryDirectory() as folder:
            stale = Path(folder) / "baseline.json"
            stale.write_text(json.dumps({"version": 1, "accepted": [
                {"fingerprint": v1_fp, "rule": "R1", "uri": "a/Dockerfile",
                 "message": "cert expires 173 days ago"}
            ]}), encoding="utf-8")
            accepted = baseline.load(stale)
        today = result("R1", "a/Dockerfile", 2, "cert expires 174 days ago")
        self.assertIn(baseline.fingerprint(old_result), accepted)
        self.assertIn(baseline.fingerprint(today), accepted)

    def test_future_baseline_format_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            stale = Path(folder) / "baseline.json"
            stale.write_text(json.dumps({"version": 99, "accepted": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                baseline.load(stale)


class RoundTrip(unittest.TestCase):
    def test_apply_drops_only_accepted_findings(self):
        doc = document(
            result("R1", "a/Dockerfile", 2, "old"),
            result("R2", "a/Dockerfile", 9, "new"),
        )
        accepted = {baseline.fingerprint(doc["runs"][0]["results"][0])}
        dropped = baseline.apply(doc, accepted)
        self.assertEqual(dropped, 1)
        self.assertEqual([item["ruleId"] for item in doc["runs"][0]["results"]], ["R2"])

    def test_write_then_load_round_trips(self):
        doc = document(result("R1", "a/Dockerfile", 2, "old"))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "nested" / "baseline.json"
            written = baseline.write(path, doc)
            self.assertEqual(written, 1)
            payload = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(payload["version"], baseline.FORMAT)
            self.assertEqual(len(baseline.load(path)), 1)
            again = document(result("R1", "a/Dockerfile", 7, "old"))
            self.assertEqual(baseline.apply(again, baseline.load(path)), 1)
            self.assertEqual(again["runs"][0]["results"], [])

    def test_missing_baseline_accepts_nothing(self):
        self.assertEqual(baseline.load(Path("/nonexistent/baseline.json")), set())
        doc = document(result("R1", "a", 1, "x"))
        self.assertEqual(baseline.apply(doc, set()), 0)


if __name__ == "__main__":
    unittest.main()
