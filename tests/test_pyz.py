"""The zipapp has to be a working distribution, not a 300 KiB souvenir."""

from __future__ import annotations

import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


@pytest.fixture(scope="module")
def pyz(tmp_path_factory) -> Path:
    import build_pyz

    return build_pyz.build(tmp_path_factory.mktemp("dist") / "seclint.pyz")


def test_archive_contains_the_engines_and_no_pycache(pyz: Path):
    names = zipfile.ZipFile(pyz).namelist()
    for package in ("secretsweep", "layerlint", "docklint", "composelint", "envlint",
                    "tlslint", "sshdguard", "sudolint", "cronlint", "workflowlint"):
        assert f"vendor/{package}/__init__.py" in names, package
    assert not [n for n in names if "__pycache__" in n]
    assert "__main__.py" in names


def test_runs_without_being_installed(pyz: Path):
    proc = subprocess.run(
        [sys.executable, str(pyz), "doctor"], capture_output=True, text=True, cwd="/"
    )
    assert proc.returncode == 0, proc.stderr
    assert "secrets      ok" in proc.stdout
    # nine engines need nothing but the standard library; workflowlint needs
    # PyYAML, which the archive deliberately does not carry.
    assert proc.stdout.count(" ok ") >= 9


def test_scans_a_fixture_tree_from_the_archive(pyz: Path, tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nENV DB_PASSWORD=hunter2\n", encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(pyz), "scan", str(tmp_path), "--fail-on", "none"],
        capture_output=True, text=True, cwd="/",
    )
    assert proc.returncode == 0, proc.stderr
    assert "engines" in proc.stdout.splitlines()[0]
    assert "findings" in proc.stdout
