"""A dotenv reader that keeps the line number, the quoting and the mistakes.

`.env` has no specification, so every loader disagrees at the edges: what counts
as a comment, whether ``export`` is allowed, whether quotes are stripped, whether
an empty value is "unset". This reader records what was written *and* what a
strict loader would make of it, so a rule can point at the line.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class Entry:
    key: str
    value: str          # as a strict loader would see it, quotes stripped
    raw: str            # exactly what followed the '='
    line: int
    quote: Optional[str] = None      # "'" or '"' when the value was quoted
    exported: bool = False
    has_inline_comment: bool = False
    unclosed_quote: bool = False

    @property
    def is_empty(self) -> bool:
        return self.value.strip() == ""


@dataclass
class EnvFile:
    path: Path
    entries: List[Entry] = field(default_factory=list)
    problems: List[Entry] = field(default_factory=list)  # lines that do not parse

    def get(self, key: str) -> Optional[Entry]:
        found = None
        for entry in self.entries:
            if entry.key == key:
                found = entry
        return found

    def keys(self) -> List[str]:
        return [entry.key for entry in self.entries]

    def duplicates(self) -> List[Entry]:
        seen, repeats = set(), []
        for entry in self.entries:
            if entry.key in seen:
                repeats.append(entry)
            seen.add(entry.key)
        return repeats


def _split_inline_comment(value: str) -> tuple[str, bool]:
    """`FOO=bar # note` ends the value; `FOO=bar#baz` does not."""
    for index, char in enumerate(value):
        if char == "#" and index > 0 and value[index - 1] in " \t":
            return value[:index].rstrip(), True
    return value, False


def parse_line(raw: str, lineno: int) -> Optional[Entry]:
    text = raw.rstrip("\n").rstrip("\r")
    body = text.lstrip()
    if not body.strip() or body.startswith("#"):
        return None
    exported = False
    if body.startswith("export "):
        exported = True
        body = body[len("export "):].lstrip()
    if "=" not in body:
        return Entry(key=body.strip(), value="", raw="", line=lineno, unclosed_quote=True)
    # Trailing whitespace is kept: it is one of the things this tool exists to see.
    key, raw_value = body.split("=", 1)
    key = key.strip()
    value_text = raw_value.lstrip()
    quote = None
    unclosed = False
    has_comment = False
    if value_text[:1] in ("'", '"'):
        quote = value_text[0]
        closing = value_text.find(quote, 1)
        if closing == -1:
            unclosed = True
            value = value_text[1:]
        else:
            value = value_text[1:closing]
            has_comment = "#" in value_text[closing + 1:]
    else:
        value, has_comment = _split_inline_comment(value_text)
        value = value.strip()
    return Entry(
        key=key,
        value=value,
        raw=raw_value,
        line=lineno,
        quote=quote,
        exported=exported,
        has_inline_comment=has_comment,
        unclosed_quote=unclosed,
    )


def parse_text(text: str, path: Path) -> EnvFile:
    env = EnvFile(path=path)
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        start = index + 1
        entry = parse_line(lines[index], start)
        if entry is not None and entry.unclosed_quote and entry.quote:
            # A value inside quotes may span lines (a pasted certificate is the
            # usual reason). Only join when a closing quote actually exists
            # later in the file; a stray unclosed quote stays a one-line
            # ENV011 instead of swallowing every line after it.
            joined = lines[index]
            look = index + 1
            while look < len(lines):
                joined = joined + "\n" + lines[look]
                probe = parse_line(joined, start)
                if not probe.unclosed_quote:
                    entry = probe
                    index = look
                    break
                look += 1
        if entry is not None:
            env.entries.append(entry)
        index += 1
    return env


def load(path: Path) -> EnvFile:
    return parse_text(path.read_text(encoding="utf-8", errors="replace"), path)
