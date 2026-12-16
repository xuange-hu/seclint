"""Command line surface.

``seclint scan .`` is the only command most people will ever type; the rest
exist so that CI and agents can ask questions without parsing prose.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import baseline, diff, discover, init, registry, report, runner, suppress
from .__about__ import __version__
from .discover import plan
from .sarif import merge, relativize

FAIL_ON = ("note", "warning", "error", "none")


def _engine_rows(runs: list[runner.EngineRun]) -> list[dict]:
    rows = []
    for item in runs:
        results = []
        rules = 0
        if item.run:
            for run in item.run.get("runs", []):
                results.extend(run.get("results", []) or [])
                rules = max(rules, len((run.get("tool", {}).get("driver", {}) or {}).get("rules", []) or []))
        rows.append(
            {
                "engine": item.engine.name,
                "package": item.engine.module,
                "files": item.file_count,
                "findings": len(results),
                "rules": rules,
                "duration": round(item.duration, 2),
                "error": item.error,
            }
        )
    return rows


def command_scan(args: argparse.Namespace) -> int:
    roots = [Path(item) for item in (args.paths or ["."])]
    missing = [str(root) for root in roots if not root.exists()]
    if missing:
        print(f"seclint: no such path: {', '.join(missing)}", file=sys.stderr)
        return 2

    try:
        engines = registry.select(args.only)
    except KeyError as exc:
        print(f"seclint: {exc.args[0]}", file=sys.stderr)
        return 2

    only_under = None
    if args.changed or args.since:
        changed = discover.changed_paths(roots[0], args.since)
        if changed is None:
            print("seclint: --changed needs a git repository (git diff failed)", file=sys.stderr)
            return 2
        only_under = {path.resolve() for path in changed}
        tree_engines = [engine.name for engine in engines if engine.scope != "file"]
        engines = tuple(engine for engine in engines if engine.scope == "file")
        if tree_engines and not args.quiet:
            print(
                f"seclint: --changed restricts to file-scoped engines; skipped {', '.join(tree_engines)} "
                f"(run without --changed for a full pass)",
                file=sys.stderr,
            )

    if len(roots) > 1:
        # Tree-scoped engines take one directory to scan; with several roots
        # there is no single tree, and silently substituting the whole working
        # directory would report files the user did not ask for. Skip them
        # loudly, the same way --changed does.
        tree_engines = [engine.name for engine in engines if engine.scope != "file"]
        if tree_engines and not args.quiet:
            print(
                f"seclint: multiple paths restricts to file-scoped engines; skipped {', '.join(tree_engines)} "
                f"(scan one root for a full pass)",
                file=sys.stderr,
            )
        engines = tuple(engine for engine in engines if engine.scope == "file")

    buckets, considered = plan(roots, engines, args.exclude or (), only_under)
    matched = sum(len(files) for files in buckets.values())
    root = roots[0] if len(roots) == 1 else Path.cwd()
    root = root if root.is_dir() else root.parent
    runs = runner.run_all(buckets, engines, root=root, jobs=args.jobs, timeout=args.timeout)

    anchor = discover.toplevel(roots[0]) or Path.cwd()
    documents = [(item.engine.name, relativize(item.run, anchor)) for item in runs if item.run]
    document = merge(documents, version=__version__)

    # Inline directives run before the baseline: a comment naming the rule is a
    # narrower statement than a whole-file baseline entry, so it must win.
    inline = suppress.apply(document, anchor, enabled=not args.no_inline_ignores)
    if inline.unused and not args.quiet:
        print(f"seclint: {inline.unused} inline directive(s) matched nothing "
              f"(stale ignore or wrong rule id)", file=sys.stderr)
    if inline.unreasoned and not args.quiet:
        print(f"seclint: {inline.unreasoned} inline directive(s) have no reason "
              f"(append `-- why` so the next reader knows)", file=sys.stderr)

    suppressed = 0
    if args.write_baseline:
        written = baseline.write(Path(args.write_baseline), document)
        if not args.quiet:
            print(f"seclint: accepted {written} findings into {args.write_baseline}", file=sys.stderr)
    if args.baseline:
        if not Path(args.baseline).exists() and not args.quiet:
            print(f"seclint: no baseline at {args.baseline}, nothing suppressed", file=sys.stderr)
        suppressed = baseline.apply(document, baseline.load(Path(args.baseline)))

    rows = _engine_rows(runs)
    if args.format == "sarif":
        text = json.dumps(document, indent=2, ensure_ascii=False)
    elif args.format == "markdown":
        text = report.to_markdown(document, rows, __version__, matched, considered, suppressed, inline)
    elif args.format == "json":
        text = json.dumps(report.to_json(document, rows, __version__, suppressed, inline), indent=2, ensure_ascii=False)
    else:
        text = report.to_text(document, rows, __version__, matched, considered, suppressed, inline)

    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
        if not args.quiet:
            print(f"wrote {args.output}")
    elif not args.quiet:
        print(text)

    failures = [row for row in rows if row["error"]]
    if failures and not args.quiet:
        for row in failures:
            print(f"seclint: {row['engine']}: {row['error']}", file=sys.stderr)

    produced = [item for item in runs if item.run is not None]
    if failures and not produced:
        # Every selected engine failed to produce a report. "No findings"
        # from a scanner that could not run is not a pass, and this is not
        # the documented degraded mode either -- that requires the other
        # engines to still have reported.
        if not args.quiet:
            print("seclint: no engine produced a report", file=sys.stderr)
        return 2

    return report.exit_code(document, args.fail_on)


def command_init(args: argparse.Namespace) -> int:
    root = Path(args.path)
    if not root.is_dir():
        print(f"seclint: {root}: not a directory", file=sys.stderr)
        return 2
    target, wrote = init.write_workflow(root, force=args.force)
    if not wrote:
        print(f"seclint: {target} already exists; --force to replace it")
        return 0
    print(f"seclint: wrote {target}")
    print("")
    print(init.BASELINE_HINT, end="")
    return 0


def command_engines(args: argparse.Namespace) -> int:
    rows = []
    for engine in registry.ENGINES:
        rows.append(
            {
                "name": engine.name,
                "package": engine.module,
                "category": engine.category,
                "patterns": list(engine.patterns),
                "description": engine.description,
                "installed": runner.available(engine),
                "upstream": engine.upstream,
            }
        )
    if args.json:
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    width = max(len(row["name"]) for row in rows)
    for row in rows:
        state = "ok" if row["installed"] else "missing"
        print(f"{row['name'].ljust(width)}  {state:7}  {row['package']:12}  {', '.join(row['patterns'])}")
        print(f"{' ' * width}  {row['description']}")
    return 0


def command_doctor(args: argparse.Namespace) -> int:
    print(f"seclint {__version__} · python {sys.version.split()[0]}")
    bad = 0
    for engine in registry.ENGINES:
        ok = runner.available(engine)
        if not ok:
            bad += 1
        print(f"  {engine.name:12} {'ok' if ok else 'MISSING'}  {engine.module}")
    return 1 if bad else 0


def command_mcp(args: argparse.Namespace) -> int:
    from .mcp_server import serve

    return serve()


def command_diff(args: argparse.Namespace) -> int:
    old_items, _ = diff.read(Path(args.old))
    new_items, _ = diff.read(Path(args.new))
    added, fixed, same = diff.compare(old_items, new_items)
    if args.format == "json":
        print(json.dumps(diff.document(args.old, args.new, added, fixed, same), indent=2, ensure_ascii=False))
    else:
        sys.stdout.write(diff.render(args.old, args.new, added, fixed, same))
    return diff.exit_code(added, args.fail_on_new)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seclint",
        description="Run every config auditor in the fleet and merge the evidence into one SARIF report.",
    )
    parser.add_argument("--version", action="version", version=f"seclint {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="audit files by extension and file name")
    scan.add_argument("paths", nargs="*", help="files or directories (default: .)")
    scan.add_argument(
        "--format",
        choices=("text", "json", "sarif", "markdown"),
        default="text",
        help="markdown is for a pull-request comment",
    )
    scan.add_argument("--fail-on", choices=FAIL_ON, default="error", help="exit 1 at or above this level")
    scan.add_argument("--only", action="append", default=[], metavar="ENGINE", help="restrict to these engines")
    scan.add_argument("--exclude", action="append", default=[], metavar="SUBSTRING", help="skip paths containing this")
    scan.add_argument("--jobs", type=int, default=4, help="engines to run in parallel")
    scan.add_argument("--timeout", type=float, default=120.0, help="per-file timeout in seconds")
    scan.add_argument("--changed", action="store_true",
                      help="only files git reports as changed (uncommitted, staged and untracked)")
    scan.add_argument("--since", metavar="REV", help="with --changed: diff against this revision instead of HEAD")
    scan.add_argument("--baseline", metavar="FILE", help="accept the findings recorded in this file and report only what is new")
    scan.add_argument("--write-baseline", metavar="FILE", help="record the current findings as accepted")
    scan.add_argument("--no-inline-ignores", action="store_true",
                      help="ignore `seclint: ignore` comments (they suppress by default)")
    scan.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    scan.add_argument("--quiet", action="store_true", help="write nothing, exit code only")
    scan.set_defaults(func=command_scan)

    diff_cmd = sub.add_parser("diff", help="compare two SARIF reports and report what changed")
    diff_cmd.add_argument("old")
    diff_cmd.add_argument("new")
    diff_cmd.add_argument("--format", choices=("text", "json"), default="text")
    diff_cmd.add_argument("--fail-on-new", choices=FAIL_ON, default="error",
                          help="exit 1 when this many *new* findings appear at or above the level")
    diff_cmd.set_defaults(func=command_diff)

    init_cmd = sub.add_parser("init", help="write the GitHub Actions workflow that runs this")
    init_cmd.add_argument("--path", default=".", help="repository root (default: current directory)")
    init_cmd.add_argument("--force", action="store_true", help="overwrite an existing workflow")
    init_cmd.set_defaults(func=command_init)

    engines = sub.add_parser("engines", help="list the engines and what they claim")
    engines.add_argument("--json", action="store_true")
    engines.set_defaults(func=command_engines)

    doctor = sub.add_parser("doctor", help="check that every engine imports")
    doctor.set_defaults(func=command_doctor)

    mcp = sub.add_parser("mcp", help="run the MCP server on stdio")
    mcp.set_defaults(func=command_mcp)

    return parser


def _utf8_streams() -> None:
    """Windows consoles default to a legacy code page, which cannot encode ▲."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(encoding="utf-8")
        except (ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())