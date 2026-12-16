"""Regression tests for the review patches A1-003 / A1-005 / A1-021.

One focused test per fix:
  - A1-003: engine failure gate — ``--only`` with an unknown engine, or every
    selected engine erroring, must exit non-zero (fail-closed). A scanner that
    cannot run must never report a clean pass.
  - A1-005: baseline directory anchor — the same repository scanned from a
    subdirectory must produce the same baseline fingerprints as from the root;
    report identity must not depend on the cwd the user invoked from.
  - A1-021: ``--changed`` on Chinese Windows — git subprocess output is decoded
    as UTF-8, so a CJK filename in the diff cannot blow up or mojibake.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

from seclint import baseline, cli, discover, runner

ROOT = Path(__file__).resolve().parents[1]


def scan_args(path, **overrides):
    """An argparse.Namespace shaped like the real `scan` parser output."""
    fields = dict(
        paths=[str(path)],
        format="text",
        fail_on="none",
        only=[],
        exclude=[],
        jobs=1,
        timeout=30.0,
        changed=False,
        since=None,
        baseline=None,
        write_baseline=None,
        no_inline_ignores=False,
        output=None,
        quiet=True,
    )
    fields.update(overrides)
    return argparse.Namespace(**fields)


def run_seclint(*args, cwd):
    """Run the CLI in a subprocess (same helper shape as test_changed.py)."""
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join([str(ROOT / "src"), str(ROOT / "vendor")])
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "seclint", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
        cwd=str(cwd),
        timeout=180,
    )


def git(cwd, *args):
    subprocess.run(["git", *args], cwd=str(cwd), check=True, capture_output=True)


# ---------------------------------------------------------------------------
# A1-003 — engine failure gate (fail-closed)
# ---------------------------------------------------------------------------


def test_only_unknown_engine_exits_nonzero(tmp_path):
    """A typo in --only must fail loudly, never silently scan nothing."""
    code = cli.command_scan(scan_args(tmp_path, only=["no-such-engine"]))
    assert code != 0


def test_engine_error_exits_nonzero(monkeypatch, tmp_path):
    """When every selected engine errors, 'no findings' is not a pass."""
    def boom(buckets, engines, root=None, jobs=4, timeout=120.0):
        return [
            runner.EngineRun(engine=engine, run=None, error="engine exploded")
            for engine in engines
        ]

    monkeypatch.setattr(cli.runner, "run_all", boom)
    code = cli.command_scan(scan_args(tmp_path))
    assert code != 0


# ---------------------------------------------------------------------------
# A1-005 — baseline fingerprints independent of the invocation directory
# ---------------------------------------------------------------------------


def test_baseline_fingerprints_same_from_root_and_subdirectory(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "t@example.com")
    git(repo, "config", "user.name", "t")
    (repo / "Dockerfile").write_text("FROM alpine\nENV DB_PASSWORD=hunter2\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "init")
    (repo / "sub").mkdir()

    def scan(cwd, target):
        finished = run_seclint(
            "scan", str(repo),
            "--write-baseline", str(target),
            "--fail-on", "none", "--quiet",
            cwd=cwd,
        )
        assert finished.returncode == 0, finished.stderr
        return baseline.load(target)

    from_root = scan(repo, tmp_path / "from-root.json")
    from_subdir = scan(repo / "sub", tmp_path / "from-subdir.json")

    assert from_root, "the fixture must produce findings to baseline"
    assert from_root == from_subdir, (
        "baseline fingerprints must not depend on the cwd the scan was invoked from"
    )


# ---------------------------------------------------------------------------
# A1-021 — git subprocess output decoded as UTF-8 (Chinese Windows)
# ---------------------------------------------------------------------------


def test_changed_paths_decodes_git_output_as_utf8(monkeypatch, tmp_path):
    """A CJK filename in `git diff --name-only` must survive the decode.

    Simulates a zh-CN Windows console: subprocess.run without an explicit
    encoding decodes with the legacy code page (GBK), which either raises or
    mojibakes UTF-8 bytes. The fix passes encoding="utf-8" explicitly.
    """
    repo = tmp_path / "repo"
    repo.mkdir()
    name = "配置-中文.yml"
    (repo / name).write_text("X=1\n", encoding="utf-8")
    utf8_name = name.encode("utf-8")

    def fake_run(command, **kwargs):
        if "rev-parse" in command:
            raw = str(repo).encode("utf-8")
        else:
            raw = utf8_name
        encoding = kwargs.get("encoding") or "gbk"  # legacy console fallback
        return SimpleNamespace(
            returncode=0,
            stdout=raw.decode(encoding, "replace"),
            stderr="",
        )

    monkeypatch.setattr(discover.subprocess, "run", fake_run)
    changed = discover.changed_paths(repo)
    assert changed is not None
    assert [path.name for path in changed] == [name]
