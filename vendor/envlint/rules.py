"""The rules.

Sixteen checks over one file format (ENV030 is opt-in via ``--check-ignored``).
Each one exists because a loader, a shell, or a person made a different assumption
about the same line — and the failure was silent. The message says what breaks,
not "consider reviewing".
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Iterator, List

from .parser import EnvFile, Entry

ERROR = "error"
WARNING = "warning"
NOTE = "note"

LEVEL_RANK = {"note": 1, "warning": 2, "error": 3}

SECRET_HINT = re.compile(
    r"(PASS|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH|DSN|CONN(?:ECTION)?_?STR)", re.I
)
PLACEHOLDER = re.compile(r"^(|changeme|change_me|your[_-].*|x{3,}|\*{3,}|<.*>|\$\{.*\}|example.*|placeholder.*|todo)$", re.I)
URL_WITH_CREDENTIALS = re.compile(r"^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I)
SHELL_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass
class Finding:
    rule: str
    level: str
    line: int
    key: str
    message: str
    fix: str


@dataclass
class Rule:
    id: str
    level: str
    title: str
    fix: str
    check: Callable[[EnvFile], Iterator[Finding]]


def _f(rule: Rule, entry: Entry, message: str) -> Finding:
    return Finding(rule.id, rule.level, entry.line, entry.key, message, rule.fix)


# --- rules -----------------------------------------------------------------


def check_secret_literal(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if SECRET_HINT.search(entry.key) and not entry.is_empty and not PLACEHOLDER.match(entry.value.strip()):
            yield _f(RULE_SECRET, entry,
                     f"`{entry.key}` holds a literal secret; a .env is a file on disk and in every backup")


def check_duplicate(env: EnvFile) -> Iterator[Finding]:
    seen: Dict[str, Entry] = {}
    for entry in env.entries:
        first = seen.get(entry.key)
        if first is not None:
            yield _f(RULE_DUPLICATE, entry,
                     f"`{entry.key}` was already set on line {first.line}; the last one wins and the first is dead weight")
        seen.setdefault(entry.key, entry)


def check_unquoted_space(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.quote is None and not entry.is_empty and re.search(r"\s", entry.value.strip()):
            yield _f(RULE_UNQUOTED_SPACE, entry,
                     f"`{entry.key}` is unquoted and contains a space; loaders that split on whitespace keep only "
                     f"`{entry.value.split()[0]}`")


def check_hash_in_value(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.quote is None and "#" in entry.value:
            yield _f(RULE_HASH, entry,
                     f"`{entry.key}` has `#` inside an unquoted value; a strict loader treats it as the start of a "
                     f"comment and the value silently ends")


def check_empty_secret(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if SECRET_HINT.search(entry.key) and entry.is_empty:
            yield _f(RULE_EMPTY_SECRET, entry,
                     f"`{entry.key}` is set to nothing; the app will usually fall back to a default or fail at boot")


def check_lowercase(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.key and entry.key != entry.key.upper():
            yield _f(RULE_LOWERCASE, entry,
                     f"`{entry.key}` is not upper case; convention and most examples assume upper case, and a mixed "
                     f"set is how two spellings of one variable appear")


def check_url_credentials(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if URL_WITH_CREDENTIALS.match(entry.value.strip()):
            yield _f(RULE_URL_CREDENTIALS, entry,
                     f"`{entry.key}` embeds a password in a URL; every log line, stack trace and crash report that "
                     f"prints the DSN prints the password")


def check_export_prefix(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.exported:
            yield _f(RULE_EXPORT, entry,
                     f"`{entry.key}` uses the `export` prefix; docker compose and most dotenv loaders keep it as part "
                     f"of the key, so the variable is never found")


def check_trailing_space(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.raw and entry.raw != entry.raw.rstrip() and not entry.is_empty:
            yield _f(RULE_TRAILING_SPACE, entry,
                     f"`{entry.key}` ends with whitespace inside its value; it will not compare equal to the same "
                     f"secret pasted elsewhere")


def check_escape_sequence(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.quote != '"' and re.search(r"\\[ntr]", entry.value):
            yield _f(RULE_ESCAPE, entry,
                     f"`{entry.key}` contains a literal `\\n` or `\\t`; without double quotes it stays two characters")


def check_unbalanced_quote(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.unclosed_quote:
            yield _f(RULE_QUOTE, entry,
                     f"`{entry.key}` has an unbalanced quote; the value runs to the end of the line and the closing "
                     f"quote ends up inside it")


def check_shell_identifier(env: EnvFile) -> Iterator[Finding]:
    for entry in env.entries:
        if entry.key and not SHELL_IDENTIFIER.match(entry.key):
            yield _f(RULE_IDENTIFIER, entry,
                     f"`{entry.key}` is not a valid shell identifier; `export $(cat .env)` and `set -a; . .env` "
                     f"will both fail on it")


def _git_tracked(path) -> bool:
    """True when git's index already contains this file. Never raises."""
    try:
        resolved = path.resolve()
        result = subprocess.run(
            ["git", "-C", str(resolved.parent), "ls-files", "--error-unmatch", "--", resolved.name],
            capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.SubprocessError, ValueError):
        return False
    return result.returncode == 0


def check_git_tracked(env: EnvFile) -> Iterator[Finding]:
    if env.path.name and _git_tracked(env.path):
        yield Finding(RULE_GIT_TRACKED.id, RULE_GIT_TRACKED.level, 1, env.path.name,
                      f"`{env.path.name}` is tracked by git; a committed .env is in the repository history even "
                      f"after a later commit deletes it, and every value in it must be treated as leaked",
                      RULE_GIT_TRACKED.fix)


RULE_SECRET = Rule("ENV001", ERROR, "secret-shaped key with a literal value",
                   "Keep real values out of the repository: read them from the environment, a secret manager, or a "
                   "`.env` that is git-ignored, and commit only the key with an empty value.", check_secret_literal)
RULE_DUPLICATE = Rule("ENV002", WARNING, "duplicate key",
                      "Delete the earlier line; two assignments for one variable means the file no longer says what "
                      "it appears to say.", check_duplicate)
RULE_UNQUOTED_SPACE = Rule("ENV003", WARNING, "unquoted value containing whitespace",
                           "Wrap the value in double quotes.", check_unquoted_space)
RULE_HASH = Rule("ENV004", NOTE, "`#` inside an unquoted value",
                 "Quote the value, or the part after `#` is read as a comment by strict loaders.", check_hash_in_value)
RULE_EMPTY_SECRET = Rule("ENV005", WARNING, "secret-shaped key set to nothing",
                         "Fill it in, or remove the line so the failure is explicit instead of a default password.",
                         check_empty_secret)
RULE_LOWERCASE = Rule("ENV006", NOTE, "lower-case key",
                      "Use upper case; two spellings of one variable is a class of bug with no upside.", check_lowercase)
RULE_URL_CREDENTIALS = Rule("ENV007", ERROR, "credentials embedded in a URL",
                            "Split the URL into host and credentials, and keep the password in its own variable.",
                            check_url_credentials)
RULE_EXPORT = Rule("ENV008", NOTE, "`export` prefix in a .env file",
                   "Drop `export`; compose and dotenv loaders treat it as part of the key.", check_export_prefix)
RULE_TRAILING_SPACE = Rule("ENV009", NOTE, "trailing whitespace inside a value",
                           "Strip it; the value will not match the same secret elsewhere.", check_trailing_space)
RULE_ESCAPE = Rule("ENV010", NOTE, "literal `\\n` / `\\t` in an unquoted value",
                   'Use double quotes if you meant a newline, or remove the backslash if you did not.',
                   check_escape_sequence)
RULE_QUOTE = Rule("ENV011", ERROR, "unbalanced quote",
                  "Close the quote; everything after it is being read as part of the value.", check_unbalanced_quote)
RULE_IDENTIFIER = Rule("ENV012", NOTE, "key is not a valid shell identifier",
                       "Rename to letters, digits and underscores, not starting with a digit.", check_shell_identifier)
RULE_GIT_TRACKED = Rule("ENV030", ERROR, ".env file is tracked by git",
                        "Remove it from the index (`git rm --cached .env`), add it to `.gitignore`, and rotate every "
                        "value it held — deleting the file in a new commit does not remove it from history.",
                        check_git_tracked)

RULE_ORDER: List[Rule] = [
    RULE_SECRET, RULE_DUPLICATE, RULE_UNQUOTED_SPACE, RULE_HASH, RULE_EMPTY_SECRET, RULE_LOWERCASE,
    RULE_URL_CREDENTIALS, RULE_EXPORT, RULE_TRAILING_SPACE, RULE_ESCAPE, RULE_QUOTE, RULE_IDENTIFIER,
    RULE_GIT_TRACKED,
]

RULES: Dict[str, Rule] = {rule.id: rule for rule in RULE_ORDER}


# --- drift against an example file -----------------------------------------


def check_drift(env: EnvFile, example: EnvFile) -> Iterator[Finding]:
    here, there = set(env.keys()), set(example.keys())
    # One finding for the whole file: fourteen notes saying the same thing is how
    # a report teaches people to scroll past it.
    undocumented = [entry for entry in env.entries if entry.key not in there]
    if undocumented:
        shown = ", ".join(f"`{entry.key}`" for entry in undocumented[:3])
        more = f" and {len(undocumented) - 3} more" if len(undocumented) > 3 else ""
        yield Finding("ENV020", NOTE, undocumented[0].line, undocumented[0].key,
                      f"{len(undocumented)} key(s) here are not in {example.path.name}: {shown}{more}; the next "
                      f"person to set up this project will not know they exist",
                      DRIFT_FIX)
    for entry in example.entries:
        if entry.key not in here:
            yield Finding("ENV021", WARNING, entry.line, entry.key,
                          f"`{entry.key}` is documented in {example.path.name} but missing here; the app will boot "
                          f"with a default or not at all",
                          DRIFT_FIX)
        if SECRET_HINT.search(entry.key) and not entry.is_empty and not PLACEHOLDER.match(entry.value.strip()):
            yield Finding("ENV022", ERROR, entry.line, entry.key,
                          f"{example.path.name} contains a real-looking value for `{entry.key}`; example files are "
                          f"committed, so this is a leak with a friendly name",
                          "Replace the value with an empty string or a placeholder.")


DRIFT_FIX = "Keep the example file and the real file in step; the example is the setup instructions."
DRIFT_RULES = {
    "ENV020": Rule("ENV020", NOTE, "key missing from the example file", DRIFT_FIX, lambda env: iter(())),
    "ENV021": Rule("ENV021", WARNING, "key in the example but missing here", DRIFT_FIX, lambda env: iter(())),
    "ENV022": Rule("ENV022", ERROR, "example file carries a real value", "Replace it with a placeholder.", lambda env: iter(())),
}


def all_rules() -> Dict[str, Rule]:
    merged = dict(RULES)
    merged.update(DRIFT_RULES)
    return merged


def scan(env: EnvFile, only: Iterable[str] = (), example: EnvFile | None = None,
         is_example: bool = False, check_ignored: bool = False) -> List[Finding]:
    wanted = {item.upper() for item in only}
    findings: List[Finding] = []
    for rule in RULE_ORDER:
        if wanted and rule.id not in wanted:
            continue
        # ENV030 asks git whether the file is committed; it is opt-in so a plain
        # scan stays a pure function of the text it was given.
        if rule.id == RULE_GIT_TRACKED.id and not (check_ignored or rule.id in wanted):
            continue
        # An example file is supposed to be empty and to carry placeholders; the
        # interesting question there is ENV022 (a real value in a committed file).
        if is_example and rule.id in ("ENV001", "ENV005", RULE_GIT_TRACKED.id):
            continue
        findings.extend(rule.check(env))
    if example is not None:
        drift = [item for item in check_drift(env, example) if not wanted or item.rule in wanted]
        findings.extend(drift)
    order = {rule.id: index for index, rule in enumerate(RULE_ORDER)}
    findings.sort(key=lambda item: (item.line, order.get(item.rule, 99)))
    return findings


def counts(findings: List[Finding]) -> Dict[str, int]:
    return {
        "error": sum(1 for item in findings if item.level == ERROR),
        "warning": sum(1 for item in findings if item.level == WARNING),
        "note": sum(1 for item in findings if item.level == NOTE),
    }
