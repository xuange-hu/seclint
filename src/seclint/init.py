"""`seclint init`: the adoption step that used to be a paragraph of prose.

The workflow this writes is deliberately short and pinned: a checkout, the
action, and the SARIF upload. Anything longer becomes something the reader has
to edit before trusting it, and an adoption step that needs editing is not
adopted.
"""

from __future__ import annotations

from pathlib import Path

WORKFLOW = """name: seclint
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  seclint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - uses: xuange-hu/seclint@v1
        with:
          path: .
          upload-sarif: "true"
          fail-on: error
"""

BASELINE_HINT = """# 1. run it locally first, see what it finds
#    pip install "git+https://github.com/xuange-hu/seclint"
#    seclint scan .
#
# 2. if the repository already has findings you are not fixing today,
#    accept them so the gate can be switched on now:
#    seclint scan . --write-baseline .seclint-baseline.json
#
# 3. commit both files. The next pull request is gated; the backlog is listed
#    in the baseline instead of being invisible.
"""


def workflow_path(root: Path) -> Path:
    return root / ".github" / "workflows" / "seclint.yml"


def write_workflow(root: Path, force: bool = False) -> tuple[Path, bool]:
    """Return ``(path, wrote)``; refuse to overwrite an existing file."""
    target = workflow_path(root)
    if target.exists() and not force:
        return target, False
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(WORKFLOW, encoding="utf-8")
    return target, True