"""Compare two seclint SARIF reports.

`--baseline` answers "is this allowed to ship". This answers a different
question: "did this change make the tree worse" — and it answers it with the
same fingerprints, so moving a line does not count as a new finding.

Two findings that share a rule, a file and a message are one entry here, the same
way they are one entry in a baseline: the fingerprint is about the claim, not
about where the claim currently sits.

The exit code is about *new* findings only. A refactor that removes forty
findings and adds one error is not a win, and it is not a pass either.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

from .sarif import _line, _text, _uri
from .baseline import _TIMEY

LEVEL_ORDER = {"none": 0, "note": 1, "warning": 2, "error": 3}

KEEP, ADDED, FIXED = "same", "added", "fixed"


@dataclass(frozen=True)
class Item:
    rule: str
    uri: str
    line: int
    level: str
    engine: str
    message: str

    @property
    def fingerprint(self) -> str:
        normalised = _TIMEY.sub("~t", " ".join(self.message.split()).lower())
        blob = "|".join((self.rule, self.uri, normalised))
        return hashlib.sha1(blob.encode("utf-8")).hexdigest()[:16]


def read(path: Path) -> Tuple[List[Item], Dict[str, int]]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    items: List[Item] = []
    for run in document.get("runs", []) or []:
        for result in run.get("results", []) or []:
            items.append(
                Item(
                    rule=result.get("ruleId", "") or "",
                    uri=_uri(result),
                    line=_line(result),
                    level=(result.get("level") or "warning").lower(),
                    engine=(result.get("properties") or {}).get("engine", ""),
                    message=_text(result),
                )
            )
    return items, {"runs": len(document.get("runs", []) or [])}


def _index(items: List[Item]) -> Dict[str, Item]:
    index: Dict[str, Item] = {}
    for item in items:
        index.setdefault(item.fingerprint, item)
    return index


def compare(old: List[Item], new: List[Item]):
    before, after = _index(old), _index(new)
    added = [after[key] for key in after.keys() - before.keys()]
    fixed = [before[key] for key in before.keys() - after.keys()]
    same = [after[key] for key in after.keys() & before.keys()]
    for group in (added, fixed, same):
        group.sort(key=lambda item: (item.uri, item.line, item.rule))
    return added, fixed, same


def render(old_label: str, new_label: str, added: List[Item], fixed: List[Item], same: List[Item]) -> str:
    lines = [
        f"{old_label} -> {new_label}",
        f"  added {len(added)} · fixed {len(fixed)} · unchanged {len(same)}",
    ]
    if added:
        lines.append("  new:")
        width = max(len(item.rule) for item in added)
        for item in added:
            engine = f"[{item.engine}]" if item.engine else ""
            lines.append(f"    + {item.rule:<{width}}  {item.uri}:{item.line}  {item.message} {engine}".rstrip())
    if fixed:
        lines.append("  gone:")
        width = max(len(item.rule) for item in fixed)
        for item in fixed:
            lines.append(f"    - {item.rule:<{width}}  {item.uri}:{item.line}")
    return "\n".join(lines) + "\n"


def document(old_label: str, new_label: str, added: List[Item], fixed: List[Item], same: List[Item]) -> dict:
    def row(item: Item) -> dict:
        return {"rule": item.rule, "file": item.uri, "line": item.line, "level": item.level,
                "engine": item.engine, "message": item.message}

    return {
        "tool": "seclint",
        "operation": "diff",
        "old": old_label,
        "new": new_label,
        "summary": {"added": len(added), "fixed": len(fixed), "unchanged": len(same)},
        "added": [row(item) for item in added],
        "fixed": [row(item) for item in fixed],
    }


def exit_code(added: List[Item], fail_on_new: str) -> int:
    if fail_on_new == "none":
        return 0
    threshold = LEVEL_ORDER[fail_on_new]
    return 1 if any(LEVEL_ORDER.get(item.level, 1) >= threshold for item in added) else 0
