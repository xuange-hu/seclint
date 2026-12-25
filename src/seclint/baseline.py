"""Accepted findings, remembered between runs.

A repository with forty pre-existing findings can never adopt a gate that fails
on all forty. A baseline says "these are known, tell me only what is new" and
turns the tool from a demo into something a real codebase can switch on.

A finding is identified by rule, file and message — deliberately not by line,
so reformatting a file or inserting a line above does not resurrect everything.

Some engine messages embed time-relative counts ("173 days ago", "17 days").
That text changes every single day, so a baseline written on Monday would
explode on Tuesday. Those phrases are neutralised to "~t" before hashing:
still distinguishable from every other message, but stable across midnights.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

FORMAT = 2

_TIMEY = re.compile(r"\b\d+\s+(?:days?|hours?|minutes?|weeks?|months?|years?)\b", re.IGNORECASE)


def _fields(result: dict) -> tuple[str, str, str]:
    rule = result.get("ruleId", "") or ""
    uri = ""
    for location in result.get("locations", []) or []:
        artifact = (location.get("physicalLocation", {}) or {}).get("artifactLocation", {}) or {}
        if artifact.get("uri"):
            uri = artifact["uri"]
            break
    message = (result.get("message", {}) or {}).get("text", "") or ""
    return rule, uri, message


def _fingerprint_fields(rule: str, uri: str, message: str) -> str:
    normalised = _TIMEY.sub("~t", " ".join(message.split()).lower())
    blob = f"{rule}|{uri}|{normalised}".encode("utf-8")
    return hashlib.sha1(blob).hexdigest()[:16]


def fingerprint(result: dict) -> str:
    """Stable id for one finding, insensitive to line numbers, ordering and
    time-relative wording ("173 days ago" today, "174" tomorrow — same id)."""
    rule, uri, message = _fields(result)
    return _fingerprint_fields(rule, uri, message)


def build(document: dict) -> dict:
    """Turn a merged report into a baseline document."""
    entries = []
    seen = set()
    for result in document["runs"][0]["results"]:
        key = fingerprint(result)
        if key in seen:
            continue
        seen.add(key)
        rule, uri, message = _fields(result)
        entries.append(
            {
                "fingerprint": key,
                "rule": rule,
                "uri": uri,
                "level": result.get("level", "none"),
                "message": message.strip()[:200],
            }
        )
    entries.sort(key=lambda entry: (entry["uri"], entry["rule"], entry["message"]))
    return {"version": FORMAT, "accepted": entries}


def write(path: Path, document: dict) -> int:
    payload = build(document)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return len(payload["accepted"])


def load(path: Path) -> set[str]:
    """Fingerprints from a baseline file; missing file means nothing is accepted."""
    if not path.exists():
        return set()
    payload = json.loads(path.read_text(encoding="utf-8"))
    version = payload.get("version")
    if version is not None and version not in (1, FORMAT):
        raise ValueError(
            f"baseline format is {version}, this seclint expects {FORMAT}; "
            "regenerate it with --write-baseline"
        )
    entries = payload.get("accepted") or payload.get("findings") or []
    if version == 1:
        # v1 -> v2 only changed time-relative wording in the hash input. Keep the
        # stored fingerprint (identical for non-timey messages) and add the v2
        # fingerprint recomputed from the stored fields, so an old baseline keeps
        # suppressing findings instead of crashing CI (real-world regression:
        # composelint's baseline written by seclint 0.13.0).
        accepted = set()
        for entry in entries:
            if entry.get("fingerprint"):
                accepted.add(entry["fingerprint"])
            rule, uri, message = entry.get("rule"), entry.get("uri"), entry.get("message")
            if rule or uri or message:
                accepted.add(_fingerprint_fields(rule or "", uri or "", message or ""))
        return accepted
    return {entry.get("fingerprint", "") for entry in entries if entry.get("fingerprint")}


def apply(document: dict, accepted: set[str]) -> int:
    """Drop findings present in the baseline; return how many were dropped."""
    if not accepted:
        return 0
    results = document["runs"][0]["results"]
    kept = [result for result in results if fingerprint(result) not in accepted]
    dropped = len(results) - len(kept)
    document["runs"][0]["results"] = kept
    return dropped

