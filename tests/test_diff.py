import json
import unittest
from pathlib import Path

from seclint import diff


def doc(*results):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "seclint"}},
                "results": [
                    {
                        "ruleId": rule,
                        "level": level,
                        "message": {"text": message},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
                        "properties": {"engine": "compose"},
                    }
                    for rule, level, uri, line, message in results
                ],
            }
        ],
    }


class Compare(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, document):
        path = Path(self.dir.name) / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_line_moves_are_not_new(self):
        old = self.write("old.sarif", doc(("CMP001", "error", "a.yml", 4, "privileged")))
        new = self.write("new.sarif", doc(("CMP001", "error", "a.yml", 40, "privileged")))
        added, fixed, same = diff.compare(diff.read(old)[0], diff.read(new)[0])
        self.assertEqual((len(added), len(fixed), len(same)), (0, 0, 1))

    def test_added_and_fixed(self):
        old = self.write("old.sarif", doc(("CMP001", "error", "a.yml", 4, "privileged")))
        new = self.write("new.sarif", doc(("CMP009", "error", "a.yml", 9, "plaintext secret")))
        added, fixed, same = diff.compare(diff.read(old)[0], diff.read(new)[0])
        self.assertEqual([item.rule for item in added], ["CMP009"])
        self.assertEqual([item.rule for item in fixed], ["CMP001"])

    def test_exit_code_only_counts_new(self):
        old = self.write("old.sarif", doc(("CMP001", "error", "a.yml", 4, "privileged")))
        new = self.write("new.sarif", doc(("CMP001", "error", "a.yml", 4, "privileged"), ("CMP013", "note", "a.yml", 1, "no healthcheck")))
        added, fixed, same = diff.compare(diff.read(old)[0], diff.read(new)[0])
        self.assertEqual(diff.exit_code(added, "error"), 0)
        self.assertEqual(diff.exit_code(added, "note"), 1)
        self.assertEqual(diff.exit_code(added, "none"), 0)

    def test_render_names_both_sides(self):
        old = self.write("old.sarif", doc(("CMP001", "error", "a.yml", 4, "privileged")))
        new = self.write("new.sarif", doc(("CMP009", "error", "a.yml", 9, "plaintext secret")))
        text = diff.render("old.sarif", "new.sarif", *diff.compare(diff.read(old)[0], diff.read(new)[0]))
        self.assertIn("added 1", text)
        self.assertIn("fixed 1", text)
        self.assertIn("CMP009", text)
