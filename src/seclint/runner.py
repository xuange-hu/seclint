"""Run one engine over the files it owns and keep its SARIF verbatim.

Every engine in the fleet already speaks ``scan PATH --sarif`` and emits SARIF
2.1.0, so the dispatcher never imports their internals. That keeps the merge
layer independent of 26 different code bases and lets any engine be upgraded on
its own schedule.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

from .registry import Engine


@dataclass
class EngineRun:
    engine: Engine
    run: dict | None
    error: str | None = None
    duration: float = 0.0
    file_count: int = 0

    @property
    def ok(self) -> bool:
        return self.run is not None and self.error is None


def _bundle() -> Path | None:
    """The ``.pyz`` we are running from, when we are running from one.

    A zipapp puts this module at ``<archive>.pyz/seclint/runner.py``. There is no
    directory to point ``PYTHONPATH`` at, but zipimport imports straight out of
    the archive — so the archive itself is the path.
    """
    for parent in Path(__file__).resolve().parents:
        if parent.suffix == ".pyz":
            return parent
    return None


def repo_root() -> Path:
    """Repository root when running from a checkout, else the package directory."""
    bundle = _bundle()
    if bundle is not None:
        return bundle
    return Path(__file__).resolve().parents[2]


def _env() -> dict[str, str]:
    """Subprocess environment: make the vendored engines importable.

    From a checkout that is ``vendor/``. Inside a zipapp the vendored packages
    are members of the archive, and ``vendor`` does not exist as a directory —
    so the archive path is what goes on ``PYTHONPATH``.
    """
    env = os.environ.copy()
    bundle = _bundle()
    # Inside the archive the engines live one level down; zipimport treats
    # "archive.pyz/vendor" as a directory on sys.path, so that is the entry.
    lookup = (bundle / "vendor") if bundle is not None else repo_root() / "vendor"
    if bundle is not None or lookup.is_dir():  # inside a zip there is no is_dir()
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{lookup}{os.pathsep}{existing}" if existing else str(lookup)
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("NO_COLOR", "1")
    return env


def _extract_json(text: str) -> dict | None:
    """Engines may print a banner before the document; take the JSON object."""
    text = text.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        return json.loads(text[start : end + 1])
    except json.JSONDecodeError:
        return None


def available(engine: Engine) -> bool:
    """True when ``python -m <module>`` resolves."""
    result = subprocess.run(
        [sys.executable, "-c", f"import {engine.module}"],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=60,
    )
    return result.returncode == 0


def _anchor(document: dict, path: Path, scope: str) -> None:
    """Force every artifact URI to an absolute path.

    Engines disagree on what a ``uri`` is relative to: ``layerlint`` prints the
    bare file name, ``docklint`` prints paths relative to the directory it
    scanned, and both are "correct". Merge needs one coordinate system, so the
    dispatcher rewrites them using the path it actually passed in.
    """
    for run in document.get("runs", []) or []:
        for result in run.get("results", []) or []:
            for location in result.get("locations", []) or []:
                physical = location.setdefault("physicalLocation", {})
                artifact = physical.setdefault("artifactLocation", {})
                uri = artifact.get("uri") or ""
                if uri and Path(uri).is_absolute():
                    continue
                if scope == "dir":
                    candidate = (path / uri) if uri else path
                    artifact["uri"] = str(candidate.resolve()) if candidate.exists() else (uri or str(path))
                else:
                    artifact["uri"] = str(path)


def _command(engine: Engine, target: Path, sarif_path: Path) -> list[str]:
    """Build the argv for one engine invocation from its registry template."""
    replacements = {"{path}": str(target), "{sarif}": str(sarif_path)}
    argv = []
    for part in engine.command:
        for placeholder, value in replacements.items():
            part = part.replace(placeholder, value)
        argv.append(part)
    return [sys.executable, "-m", engine.module, *argv]


def _writes_sarif_to_file(engine: Engine) -> bool:
    """Some engines only offer ``--sarif PATH``, writing the report themselves."""
    return any("{sarif}" in part for part in engine.command)


def _distinct_files(document: dict | None) -> int:
    seen = set()
    for run in (document or {}).get("runs", []) or []:
        for result in run.get("results", []) or []:
            for location in result.get("locations", []) or []:
                uri = (location.get("physicalLocation", {}) or {}).get("artifactLocation", {}).get("uri")
                if uri:
                    seen.add(uri)
    return len(seen)


def run_engine(engine: Engine, files: list[Path], root: Path | None = None, timeout: float = 120.0) -> EngineRun:
    """Scan the targets this engine owns.

    File-scoped engines get one process per file, which costs startup time but
    isolates a crash to a single file and keeps the SARIF of the others usable.
    Directory-scoped engines see the whole tree once so they can reason about
    compose-plus-Dockerfile relationships that no single file reveals.
    """
    if engine.scope == "dir":
        targets = [root] if root is not None else []
    else:
        targets = files

    if not targets:
        return EngineRun(engine=engine, run=None, error=None, file_count=0)

    started = time.perf_counter()
    merged: dict | None = None
    errors: list[str] = []

    for path in targets:
        with tempfile.TemporaryDirectory() as scratch:
            sarif_path = Path(scratch) / "report.sarif"
            command = _command(engine, path, sarif_path)
            try:
                result = subprocess.run(
                    command,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    env=_env(),
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                errors.append(f"{path.name}: timeout after {timeout:.0f}s")
                continue
            if _writes_sarif_to_file(engine):
                document = _extract_json(sarif_path.read_text(encoding="utf-8")) if sarif_path.exists() else None
            else:
                document = _extract_json(result.stdout)
            if document is None:
                detail = (result.stderr or result.stdout or "").strip().splitlines()
                errors.append(f"{path.name}: {detail[0] if detail else 'no SARIF output'}")
                continue
        _anchor(document, path, engine.scope)
        if merged is None:
            merged = document
        else:
            for run in document.get("runs", []):
                merged.setdefault("runs", []).append(run)

    if engine.scope == "dir":
        counted = _distinct_files(merged) or len(files)
    else:
        counted = len(files)

    return EngineRun(
        engine=engine,
        run=merged,
        error="; ".join(errors) if errors else None,
        duration=time.perf_counter() - started,
        file_count=counted,
    )


def run_all(
    buckets: dict[str, list[Path]],
    engines: tuple[Engine, ...],
    root: Path | None = None,
    jobs: int = 4,
    timeout: float = 120.0,
) -> list[EngineRun]:
    """Run the selected engines concurrently; each engine is one task."""
    todo = [(engine, buckets.get(engine.name, [])) for engine in engines]
    if not todo:
        return []
    workers = max(1, min(jobs, len(todo)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(run_engine, engine, files, root, timeout) for engine, files in todo]
        return [future.result() for future in futures]