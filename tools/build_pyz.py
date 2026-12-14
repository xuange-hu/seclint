"""Build ``dist/seclint.pyz`` — the whole dispatcher in one file.

A zipapp is the one distribution channel that needs no index, no token and no
network: `python3 seclint.pyz scan .` works on a box that has Python and
nothing else. The vendored engines go in as archive members, and `runner._env`
puts the archive on `PYTHONPATH` so `python -m layerlint` resolves through
zipimport.

`workflowlint` is the one engine with a third-party dependency (PyYAML). It is
not bundled: without PyYAML the other nine engines still run and `seclint
doctor` says workflowlint is missing, which is honest and is also what the
exit codes are for.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = """import sys

from seclint.cli import main

sys.exit(main())
"""


def build(destination: Path | None = None) -> Path:
    destination = destination or ROOT / "dist" / "seclint.pyz"
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as scratch:
        stage = Path(scratch) / "app"
        stage.mkdir()
        (stage / "__main__.py").write_text(MAIN, encoding="utf-8")
        shutil.copytree(ROOT / "src" / "seclint", stage / "seclint",
                        ignore=shutil.ignore_patterns("__pycache__"))
        for engine in sorted((ROOT / "vendor").iterdir()):
            if not engine.is_dir():
                continue
            shutil.copytree(engine, stage / "vendor" / engine.name,
                            ignore=shutil.ignore_patterns("__pycache__"))
        zipapp.create_archive(stage, target=destination, interpreter="/usr/bin/env python3", compressed=True)
    return destination


if __name__ == "__main__":
    out = build()
    print(f"{out}  {out.stat().st_size / 1024:.0f} KiB")
