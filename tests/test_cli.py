"""End to end: the CLI has to work from a checkout with nothing installed."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def run(*args, cwd=None):
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "vendor")])
    env["NO_COLOR"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "seclint", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=cwd or ROOT,
        timeout=180,
    )


class Scan(unittest.TestCase):
    def test_text_report_names_every_engine(self):
        finished = run("scan", str(FIXTURES), "--fail-on", "none")
        self.assertEqual(finished.returncode, 0, finished.stderr)
        for engine in ("dockerfile", "container", "compose", "tls", "secrets", "sshd", "cron", "env"):
            self.assertIn(engine, finished.stdout)

    def test_exit_code_follows_fail_on(self):
        self.assertEqual(run("scan", str(FIXTURES), "--fail-on", "error", "--quiet").returncode, 1)
        self.assertEqual(run("scan", str(FIXTURES), "--fail-on", "none", "--quiet").returncode, 0)

    def test_json_report_is_machine_readable(self):
        finished = run("scan", str(FIXTURES), "--format", "json", "--fail-on", "none")
        payload = json.loads(finished.stdout)
        self.assertGreater(payload["summary"]["total"], 0)
        self.assertEqual({row["engine"] for row in payload["engines"]}, {"dockerfile", "container", "compose", "tls", "secrets", "sshd", "cron", "env", "sudo", "workflow"})
        first = payload["findings"][0]
        self.assertTrue({"engine", "rule", "level", "uri", "line", "message"} <= set(first))

    def test_sarif_report_is_valid_shape(self):
        finished = run("scan", str(FIXTURES), "--format", "sarif", "--fail-on", "none")
        payload = json.loads(finished.stdout)
        self.assertEqual(payload["version"], "2.1.0")
        run_doc = payload["runs"][0]
        self.assertEqual(run_doc["tool"]["driver"]["name"], "seclint")
        self.assertGreater(len(run_doc["results"]), 0)
        self.assertTrue(run_doc["tool"]["driver"]["rules"])

    def test_output_file_is_written(self):
        target = FIXTURES.parent / "report.sarif"
        finished = run("scan", str(FIXTURES), "--format", "sarif", "--fail-on", "none", "-o", str(target))
        self.assertEqual(finished.returncode, 0)
        self.assertTrue(target.exists())
        self.assertIn('"version": "2.1.0"', target.read_text(encoding="utf-8"))
        target.unlink()

    def test_cross_engine_corroboration_is_reported(self):
        """layerlint and docklint both read Dockerfile; their agreement must surface."""
        finished = run("scan", str(FIXTURES), "--format", "json", "--fail-on", "none")
        payload = json.loads(finished.stdout)
        flagged = [item for item in payload["findings"] if item.get("corroborated")]
        self.assertTrue(flagged)
        self.assertTrue(any(len(item["corroboration"]) >= 3 for item in flagged), "three engines should agree on the credential line")
        self.assertEqual({item["uri"] for item in flagged},
                         {"tests/fixtures/Dockerfile", "tests/fixtures/docker-compose.yml", "tests/fixtures/.env"})
        dotenv = [item for item in flagged if item["uri"] == "tests/fixtures/.env"]
        self.assertEqual({engine for item in dotenv for engine in item["corroboration"]}, {"env", "secrets"},
                         "envlint judges the structure, secretsweep the value: same line")
        secret_line = [
            item for item in flagged
            if item["uri"] == "tests/fixtures/docker-compose.yml" and item["line"] == 8
        ]
        self.assertEqual(len(secret_line), 3, "one finding per engine, all on line 8")
        for item in secret_line:
            self.assertEqual(
                set(item["corroboration"]),
                {"compose", "container", "secrets"},
                "each finding must list all three engines",
            )

    def test_unknown_engine_fails_loudly(self):
        finished = run("scan", str(FIXTURES), "--only", "nope")
        self.assertEqual(finished.returncode, 2)
        self.assertIn("unknown engine", finished.stderr)

    def test_only_restricts_engines(self):
        finished = run("scan", str(FIXTURES), "--only", "sshd", "--format", "json", "--fail-on", "none")
        payload = json.loads(finished.stdout)
        self.assertEqual([row["engine"] for row in payload["engines"]], ["sshd"])
        self.assertTrue(all(item["engine"] == "sshd" for item in payload["findings"]))

    def test_empty_directory_is_not_an_error(self):
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            finished = run("scan", folder, "--fail-on", "none")
            self.assertEqual(finished.returncode, 0)
            self.assertIn("no findings", finished.stdout)


class Markdown(unittest.TestCase):
    def test_markdown_has_a_table_and_one_row_per_finding(self):
        proc = run("scan", "tests/fixtures", "--fail-on", "none", "--format", "markdown")
        self.assertEqual(proc.returncode, 0)
        out = proc.stdout
        self.assertIn("### seclint", out)
        self.assertIn("| file | line | level | rule | message | engines |", out)
        report = json.loads(run("scan", "tests/fixtures", "--fail-on", "none", "--format", "json").stdout)
        body = [line for line in out.splitlines() if line.startswith("| `")]
        self.assertEqual(len(body), len(report["findings"]))

    def test_markdown_escapes_pipes_in_messages(self):
        out = run("scan", "tests/fixtures", "--fail-on", "none", "--format", "markdown").stdout
        for line in out.splitlines():
            if line.startswith("| `"):
                self.assertEqual(line.count("|") - line.count("\\|"), 7)

    def test_markdown_names_corroboration_as_a_pair(self):
        out = run("scan", "tests/fixtures", "--fail-on", "none", "--format", "markdown").stdout
        self.assertIn("**env, secrets**", out)

    def test_markdown_says_clean_when_clean(self):
        with tempfile.TemporaryDirectory() as scratch:
            (Path(scratch) / "README.md").write_text("nothing to audit here\n", encoding="utf-8")
            out = run("scan", scratch, "--fail-on", "none", "--format", "markdown").stdout
        self.assertIn("No findings", out)


class Engines(unittest.TestCase):
    def test_engine_list_includes_patterns(self):
        payload = json.loads(run("engines", "--json").stdout)
        names = {row["name"] for row in payload}
        self.assertEqual(names, {"dockerfile", "container", "compose", "tls", "secrets", "sshd", "cron", "env", "sudo", "workflow"})
        self.assertTrue(all(row["installed"] for row in payload))


class Mcp(unittest.TestCase):
    def test_handshake_and_tool_call(self):
        messages = "\n".join(
            [
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "seclint_scan", "arguments": {"path": str(FIXTURES)}},
                    }
                ),
            ]
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "vendor")])
        env["PYTHONIOENCODING"] = "utf-8"
        finished = subprocess.run(
            [sys.executable, "-m", "seclint", "mcp"],
            input=messages + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=env,
            timeout=180,
        )
        replies = [json.loads(line) for line in finished.stdout.splitlines() if line.strip()]
        self.assertEqual(replies[0]["result"]["serverInfo"]["name"], "seclint")
        self.assertEqual(len(replies[1]["result"]["tools"]), 3)
        payload = json.loads(replies[2]["result"]["content"][0]["text"])
        self.assertGreater(payload["summary"]["total"], 0)


if __name__ == "__main__":
    unittest.main()

class Init(unittest.TestCase):
    def test_init_writes_a_workflow_that_parses(self):
        with tempfile.TemporaryDirectory() as scratch:
            proc = run("init", "--path", scratch)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            target = Path(scratch) / ".github/workflows/seclint.yml"
            self.assertTrue(target.exists())
            text = target.read_text(encoding="utf-8")
            self.assertIn("xuange-hu/seclint@v1", text)
            self.assertIn("security-events: write", text)
            self.assertTrue(text.startswith("name: seclint"))

    def test_init_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as scratch:
            run("init", "--path", scratch)
            target = Path(scratch) / ".github/workflows/seclint.yml"
            target.write_text("name: mine\n", encoding="utf-8")
            second = run("init", "--path", scratch)
            self.assertEqual(second.returncode, 0)
            self.assertIn("already exists", second.stdout)
            self.assertEqual(target.read_text(encoding="utf-8"), "name: mine\n")

    def test_init_force_replaces(self):
        with tempfile.TemporaryDirectory() as scratch:
            target = Path(scratch) / ".github/workflows/seclint.yml"
            target.parent.mkdir(parents=True)
            target.write_text("name: mine\n", encoding="utf-8")
            self.assertEqual(run("init", "--path", scratch, "--force").returncode, 0)
            self.assertIn("xuange-hu/seclint@v1", target.read_text(encoding="utf-8"))

    def test_init_rejects_a_missing_directory(self):
        self.assertEqual(run("init", "--path", "/nope/nope").returncode, 2)
