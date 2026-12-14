"""Accepted findings, recorded so a repository with history can still gate.

Fingerprint is rule + file + message, with no line number: reformatting a .env
must not resurrect everything that was accepted.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

from . import __about__
from .rules import Finding

FORMAT = "envlint-baseline/1"


def fingerprint(finding: Finding, label: str) -> str:
    blob = f"{finding.rule}|{label}|{' '.join(finding.message.split()).lower()}"
    return hashlib.sha1(blob.encode("utf-8")).hexdigest()[:16]


def write(path: Path, pairs: Sequence[Tuple[str, Finding, str]]) -> int:
    entries = [
        {
            "fingerprint": fingerprint(finding, label),
            "rule": finding.rule,
            "file": label,
            "line": finding.line,
            "key": finding.key,
            "reason": reason,
        }
        for label, finding, reason in pairs
    ]
    document = {"format": FORMAT, "tool": "envlint", "version": __about__.__version__, "entries": entries}
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(entries)


def load(path: Path) -> set:
    document = json.loads(path.read_text(encoding="utf-8"))
    return {entry["fingerprint"] for entry in document.get("entries", [])}


def apply(pairs: Iterable[Tuple[str, Finding]], accepted: set):
    kept, hits = [], []
    for label, finding in pairs:
        if fingerprint(finding, label) in accepted:
            hits.append((label, finding))
        else:
            kept.append((label, finding))
    return kept, hits
