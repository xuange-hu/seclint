import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(*args, cwd):
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "vendor")])
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run([sys.executable, "-m", "seclint", *args],
                          capture_output=True, text=True, encoding="utf-8", env=env, cwd=str(cwd))


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True)


class Changed(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.repo = Path(self.dir.name)
        git(self.repo, "init", "-q")
        git(self.repo, "config", "user.email", "t@example.com")
        git(self.repo, "config", "user.name", "t")
        (self.repo / "Dockerfile").write_text("FROM alpine\nUSER root\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "init")

    def test_untracked_file_is_scanned(self):
        (self.repo / ".env").write_text("export DB_PASSWORD=hunter2\n")
        finished = run("scan", ".", "--changed", "--format", "json", "--fail-on", "none", cwd=self.repo)
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertIn("env", finished.stdout)
        self.assertIn("ENV001", finished.stdout)

    def test_modified_file_is_scanned(self):
        (self.repo / "Dockerfile").write_text("FROM alpine\nUSER root\nENV DB_PASSWORD=hunter2\n")
        finished = run("scan", ".", "--changed", "--format", "json", "--fail-on", "none", cwd=self.repo)
        self.assertIn("dockerfile", finished.stdout)

    def test_clean_tree_has_nothing_to_scan(self):
        finished = run("scan", ".", "--changed", "--format", "json", "--fail-on", "none", cwd=self.repo)
        payload = json.loads(finished.stdout)
        self.assertEqual(payload["summary"]["total"], 0)
        self.assertEqual(payload["summary"]["files"], 0)

    def test_outside_a_repository_is_a_usage_error(self):
        with tempfile.TemporaryDirectory() as plain:
            Path(plain, "Dockerfile").write_text("FROM alpine\n")
            finished = run("scan", ".", "--changed", cwd=plain)
            self.assertEqual(finished.returncode, 2)
            self.assertIn("git", finished.stderr)


if __name__ == "__main__":
    unittest.main()
