"""The zipapp has to be a working distribution, not a 300 KiB souvenir.

Written with ``unittest`` like the rest of this repository: the CI job runs
``python -m unittest discover``, and a pytest-style module fails at collection
on a machine that only has the standard library.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

ENGINES = (
    "secretsweep",
    "layerlint",
    "docklint",
    "composelint",
    "envlint",
    "tlslint",
    "sshdguard",
    "sudolint",
    "cronlint",
    "workflowlint",
)


class Zipapp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import build_pyz

        cls._tmp = tempfile.TemporaryDirectory()
        cls.pyz = build_pyz.build(Path(cls._tmp.name) / "seclint.pyz")

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_archive_contains_every_engine_and_no_pycache(self):
        names = zipfile.ZipFile(self.pyz).namelist()
        for package in ENGINES:
            self.assertIn(f"vendor/{package}/__init__.py", names, package)
        self.assertIn("__main__.py", names)
        self.assertEqual([n for n in names if "__pycache__" in n], [])

    def test_runs_without_being_installed(self):
        proc = subprocess.run(
            [sys.executable, str(self.pyz), "doctor"], capture_output=True, text=True, encoding='utf-8', errors='replace', cwd="/"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("secrets      ok", proc.stdout)
        # Nine engines need nothing but the standard library. workflowlint needs
        # PyYAML, which the archive deliberately does not carry, so the honest
        # assertion is "at least nine", not "ten".
        self.assertGreaterEqual(proc.stdout.count(" ok "), 9)

    def test_scans_a_tree_from_outside_the_checkout(self):
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "Dockerfile").write_text(
                "FROM python:3.12\nENV DB_PASSWORD=hunter2\n", encoding="utf-8"
            )
            proc = subprocess.run(
                [sys.executable, str(self.pyz), "scan", scratch, "--fail-on", "none"],
                capture_output=True, text=True, encoding='utf-8', errors='replace', cwd="/",
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("engines", proc.stdout.splitlines()[0])
        self.assertIn("findings", proc.stdout)

    def test_the_archive_carries_source_not_a_path(self):
        text = zipfile.ZipFile(self.pyz).read("seclint/registry.py").decode("utf-8")
        self.assertIn("workflowlint", text)


if __name__ == "__main__":
    unittest.main()