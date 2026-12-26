"""Command line."""

from __future__ import annotations

import argparse
import sys
from typing import List
from pathlib import Path

from . import __about__, baseline, report
from .parser import load
from .rules import LEVEL_RANK, RULE_ORDER, all_rules, scan

EXAMPLE_NAMES = (".env.example", ".env.sample", ".env.template", ".env.dist")


def _is_example(path: Path) -> bool:
    return path.name in EXAMPLE_NAMES or path.name.endswith((".example", ".sample", ".template", ".dist"))


def _is_env_file(path: Path) -> bool:
    name = path.name
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def find_files(targets) -> List[Path]:
    found: List[Path] = []
    for target in targets:
        path = Path(target)
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            for candidate in sorted(path.rglob("*")):
                if candidate.is_file() and _is_env_file(candidate) and ".git" not in candidate.parts:
                    found.append(candidate)
    return found


def _relativize(path: Path) -> str:
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _example_for(path: Path, explicit: str | None):
    if explicit:
        candidate = Path(explicit)
        return candidate if candidate.exists() else None
    for name in EXAMPLE_NAMES:
        sibling = path.parent / name
        if sibling.exists() and sibling.name != path.name:
            return sibling
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="envlint",
        description="Audit .env files for the mistakes that only show up in production.",
    )
    parser.add_argument("--version", action="version", version=f"envlint {__about__.__version__}")
    sub = parser.add_subparsers(dest="command")

    scan_cmd = sub.add_parser("scan", help="scan .env files")
    scan_cmd.add_argument("targets", nargs="*", default=["."], help="files or directories")
    scan_cmd.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    scan_cmd.add_argument("--fail-on", choices=("error", "warning", "note", "none"), default="error")
    scan_cmd.add_argument("--only", action="append", default=[], help="limit to these rule ids")
    scan_cmd.add_argument("--example", metavar="FILE", help="compare against this example file")
    scan_cmd.add_argument("-o", "--output", metavar="FILE", help="write the report to a file instead of stdout")
    scan_cmd.add_argument("--quiet", action="store_true", help="write nothing, exit code only")
    scan_cmd.add_argument("--baseline", metavar="FILE", help="ignore findings recorded in this file")
    scan_cmd.add_argument("--write-baseline", metavar="FILE",
                          help="record everything found now, then report nothing as new")
    scan_cmd.add_argument("--check-ignored", action="store_true",
                          help="ask git whether each .env file is tracked (ENV030); skipped outside a repository")

    rules_cmd = sub.add_parser("rules", help="list every rule with its reasoning")
    rules_cmd.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def run_rules(as_json: bool) -> int:
    if as_json:
        print(report.dumps([
            {"id": rule.id, "level": rule.level, "title": rule.title, "fix": rule.fix}
            for rule in RULE_ORDER
        ]), end="")
        return 0
    for rule in RULE_ORDER:
        print(f"{rule.id}  {rule.level:<7}  {rule.title}")
        print(f"          fix: {rule.fix}")
    return 0


def run_scan(args) -> int:
    files = find_files(args.targets or ["."])
    if not files:
        print("envlint: no .env files found", file=sys.stderr)
        return 2

    per_file = {}
    pairs = []
    for path in files:
        label = _relativize(path)
        try:
            env = load(path)
        except OSError as error:
            print(f"envlint: {label}: {error}", file=sys.stderr)
            return 2
        example = _example_for(path, args.example)
        example_env = load(example) if example is not None else None
        findings = scan(env, args.only, example_env, is_example=_is_example(path),
                        check_ignored=args.check_ignored)
        per_file[label] = findings
        pairs.extend((label, finding) for finding in findings)

    if args.write_baseline:
        written = baseline.write(Path(args.write_baseline), [(label, finding, "") for label, finding in pairs])
        print(f"envlint: recorded {written} findings in {args.write_baseline}")
        return 0

    suppressed = 0
    if args.baseline:
        accepted = baseline.load(Path(args.baseline))
        pairs, hits = baseline.apply(pairs, accepted)
        suppressed = len(hits)
        kept = {label: [] for label in per_file}
        for label, finding in pairs:
            kept.setdefault(label, []).append(finding)
        per_file = kept

    total = [finding for _, finding in pairs]

    if args.format == "text":
        body = f"envlint {__about__.__version__} · {len(files)} files · {len(total)} findings\n"
        for label in per_file:
            body += report.text(label, per_file[label])
        line = report.summary_line(total)
        if suppressed:
            line += f" · {suppressed} suppressed by baseline"
        body += line + "\n"
    elif args.format == "json":
        docs = [report.json_document(label, per_file[label]) for label in per_file]
        for doc in docs:
            doc["suppressed"] = suppressed
        if len(docs) == 1:
            body = report.dumps(docs[0])
        else:
            body = report.dumps({"tool": "envlint", "files": docs, "suppressed": suppressed})
    else:
        rules = all_rules()
        runs = [report.sarif(label, per_file[label], rules) for label in per_file]
        merged = runs[0] if len(runs) == 1 else _merge(runs)
        body = report.dumps(merged)

    if args.output:
        Path(args.output).write_text(body, encoding="utf-8")
        if not args.quiet:
            print(f"wrote {args.output}")
    elif not args.quiet:
        sys.stdout.write(body)

    if args.fail_on == "none" or not total:
        return 0
    threshold = LEVEL_RANK[args.fail_on]
    return 1 if any(LEVEL_RANK[item.level] >= threshold for item in total) else 0


def _merge(runs):
    base = runs[0]
    driver = base["runs"][0]["tool"]["driver"]
    results, rules = [], {}
    for run in runs:
        entry = run["runs"][0]
        for rule in entry["tool"]["driver"]["rules"]:
            rules[rule["id"]] = rule
        results.extend(entry["results"])
    driver["rules"] = list(rules.values())
    base["runs"][0]["results"] = results
    return base


def _utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def main(argv=None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in (None, "scan"):
        if args.command is None:
            args = parser.parse_args(["scan"])
        return run_scan(args)
    if args.command == "rules":
        return run_rules(args.format == "json")
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
