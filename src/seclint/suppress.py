"""Inline suppression directives — keep the exception next to the code.

A baseline file answers "this repository already had these 110 findings".
It cannot answer "this one line is fine, and here is why", and the reason
lives in the review comment nobody reads. So a file may carry directives:

    DB_PASSWORD=hunter2          # seclint: ignore ENV001,secretsweep:DB001
    # seclint: ignore-next-line CMP007
    privileged: true
    # seclint: ignore-file LYR401

Design rules, in order of importance:

1. **Suppression must be visible.** The text report prints how many findings
   were dropped and how many directives matched nothing, because a silent
   ignore list is how a scanner quietly stops working.
2. **Directives never invent findings.** They can only remove; an unknown rule
   name suppresses nothing (and shows up as unused) instead of failing the run.
3. **Files are the source of truth.** The directive is parsed from the file the
   finding points at, not from a side table that can drift.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

# `#` covers Python, shell, Dockerfile, .env, sshd_config, crontab and YAML;
# `//` covers JS/Go; `;` and `--` cover ini/lua/sql and SQL respectively.
_COMMENT = r"(?:#|//|;|--|<!--)"
_DIRECTIVE = re.compile(r"seclint:\s*ignore(-next-line|-file)?\s*([^\r\n]*)")
_RULE = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]*")


@dataclass
class Summary:
    """What the directives did, so the caller can be honest about it."""

    suppressed: int = 0
    directives: int = 0
    unused: int = 0
    unreasoned: int = 0
    enabled: bool = True

    def as_dict(self) -> dict:
        return {
            "inline_suppressed": self.suppressed,
            "inline_directives": self.directives,
            "inline_unused": self.unused,
            "inline_unreasoned": self.unreasoned,
        }


@dataclass
class Directive:
    """One parsed ``seclint: ignore`` comment."""

    kind: str  # "line" | "next-line" | "file"
    line: int
    rules: set[str] | None  # None means "every rule"
    raw: str = ""
    reason: str = ""
    used: bool = False

    def covers(self, rule: str, lineno: int) -> bool:
        if self.rules is not None and rule not in self.rules and "*" not in self.rules:
            return False
        if self.kind == "file":
            return True
        if self.kind == "line":
            return lineno == self.line
        return lineno == self.line + 1


_REASON = re.compile(r"(?:^|\s)(?:--|—{1,2}|because)\s+")


def _split(text: str) -> tuple[str, str]:
    """Split a directive body into (rule list, reason)."""
    text = text.split("-->")[0]
    match = _REASON.search(text)
    if match:
        head, tail = text[: match.start()], text[match.end() :]
    else:
        head, tail = text, ""
    head = re.split(r"\s" + _COMMENT, head)[0]
    return head, tail.strip()


def _rules(text: str) -> set[str] | None:
    """Rule ids named by a directive; ``None`` means "all rules here"."""
    found = {tok for tok in _RULE.findall(text) if tok.lower() not in ("and", "or")}
    return found or None


def parse(text: str) -> list[Directive]:
    """Read every directive out of one file's text, in file order."""
    directives: list[Directive] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _DIRECTIVE.search(line)
        if not match:
            continue
        kind = (match.group(1) or "").lstrip("-") or "line"
        head, reason = _split(match.group(2) or "")
        directives.append(
            Directive(kind=kind, line=lineno, rules=_rules(head), raw=line.strip(), reason=reason)
        )
    return directives


def _uri(result: dict) -> str:
    location = (result.get("locations") or [{}])[0].get("physicalLocation", {}) or {}
    return (location.get("artifactLocation", {}) or {}).get("uri", "") or ""


def _line(result: dict) -> int:
    location = (result.get("locations") or [{}])[0].get("physicalLocation", {}) or {}
    return int((location.get("region", {}) or {}).get("startLine", 0) or 0)


def apply(document: dict, root: Path | None = None, enabled: bool = True) -> Summary:
    """Drop results covered by inline directives; mutate ``document`` in place."""
    if not enabled:
        return Summary(enabled=False)
    root = root or Path.cwd()
    runs = document.get("runs") or []
    if not runs:
        return Summary()

    cache: dict[str, list[Directive]] = {}
    kept: list[dict] = []
    summary = Summary()
    for result in runs[0].get("results", []) or []:
        uri = _uri(result)
        lineno = _line(result)
        rule = result.get("ruleId", "")
        path = Path(uri) if uri else None
        if path is None or lineno <= 0:
            kept.append(result)
            continue
        key = str(path)
        if key not in cache:
            try:
                cache[key] = parse((root / path).read_text(encoding="utf-8", errors="replace"))
            except OSError:
                cache[key] = []
        hit = next((d for d in cache[key] if d.covers(rule, lineno)), None)
        if hit is None:
            kept.append(result)
            continue
        hit.used = True
        summary.suppressed += 1

    runs[0]["results"] = kept
    for directives in cache.values():
        summary.directives += len(directives)
        summary.unused += sum(1 for d in directives if not d.used)
        summary.unreasoned += sum(1 for d in directives if d.used and not d.reason)
    return summary
