"""Output: text for humans, JSON for scripts, SARIF for code scanning."""

from __future__ import annotations

import json
from typing import Dict, List

from . import __about__
from .rules import ERROR, LEVEL_RANK, NOTE, WARNING, Finding, counts

_LETTER = {ERROR: "E", WARNING: "W", NOTE: "N"}
_LEVEL_WORD = {ERROR: "error", WARNING: "warning", NOTE: "note"}


def text(label: str, findings: List[Finding]) -> str:
    if not findings:
        return ""
    width = max(len(item.rule) for item in findings)
    lines = [label]
    for item in findings:
        lines.append(f"  {item.line:>4}  {_LETTER[item.level]}  {item.rule:<{width}}  {item.message}  [{item.key}]")
    return "\n".join(lines) + "\n"


def summary_line(findings: List[Finding]) -> str:
    tally = counts(findings)
    worst = max((item.level for item in findings), key=lambda level: LEVEL_RANK[level], default=None)
    body = f"{len(findings)} findings ({tally[ERROR]} error, {tally[WARNING]} warning, {tally[NOTE]} note)"
    return f"{body} · max {worst}" if worst else f"{body} · clean"


def json_document(label: str, findings: List[Finding]) -> dict:
    return {
        "tool": "envlint",
        "version": __about__.__version__,
        "file": label,
        "summary": counts(findings),
        "findings": [
            {
                "ruleId": item.rule,
                "level": _LEVEL_WORD[item.level],
                "line": item.line,
                "key": item.key,
                "message": item.message,
                "fix": item.fix,
            }
            for item in findings
        ],
    }


def sarif(label: str, findings: List[Finding], rules: Dict[str, object]) -> dict:
    fired = {}
    for item in findings:
        fired.setdefault(item.rule, rules[item.rule])
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "envlint",
                        "version": __about__.__version__,
                        "informationUri": "https://github.com/xuange-hu/envlint",
                        "rules": [
                            {
                                "id": rule.id,
                                "name": rule.id,
                                "shortDescription": {"text": rule.title},
                                "fullDescription": {"text": rule.fix},
                                "defaultConfiguration": {"level": rule.level},
                            }
                            for rule in fired.values()
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": item.rule,
                        "level": item.level,
                        "message": {"text": item.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": label},
                                    "region": {"startLine": max(1, item.line)},
                                }
                            }
                        ],
                        "properties": {"key": item.key, "fix": item.fix},
                    }
                    for item in findings
                ],
            }
        ],
    }


def dumps(document) -> str:
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"
