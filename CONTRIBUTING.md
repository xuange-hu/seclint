# Contributing

The most useful contribution here is not code — it is **a file whose auditor is
missing**. If you can name a file that has a "wrong" and a "right" way to write
it, and a rule that a reviewer would agree with, that engine belongs in this
dispatcher.

## Adding an engine (the whole recipe)

An engine is an ordinary Python package that can be run as a module and writes
SARIF. It does not import anything from `seclint`, and `seclint` does not import
it. The contract is:

```bash
python -m <package> scan <path> --sarif -   # SARIF on stdout
python -m <package> scan <path> --sarif <file>  # or to a file, if that is easier
```

Exit code 0 means "ran". Findings are not a failure — `--fail-on` decides that,
in the dispatcher, for the whole fleet.

Then:

1. **Vendor the package.** `cp -r path/to/repo/src/<package> vendor/<package>`.
   Vendoring, not depending: the dispatcher ships one installable thing, and a
   broken upstream does not break `pip install`.
2. **Add one `Engine` row** in `src/seclint/registry.py`: `name`, `module`,
   `patterns` (globs matched against both the full relative path and the
   basename), `description`, `command`, `scope` (`file` = one process per owned
   file, `dir` = one process over the whole tree), `category`, `upstream`.
3. **Add a fixture** under `tests/fixtures/` — a small file that is wrong in
   exactly the ways the new rules describe, plus one that is right. The right
   one matters: a rule that fires on clean input is worse than no rule.
4. **Run it**: `PYTHONPATH=src:vendor python -m seclint scan tests/fixtures
   --fail-on none`. The heading should now say eleven engines, and the new
   engine's lines should appear.
5. **Update the counts** wherever they are written down: `CHANGELOG.md`, the
   README engine table, `docs/engines.md`, `docs/WHY.md`. A number in a README
   is a claim; the test suite checks only some of them, so grep.
6. **Bump** `src/seclint/__about__.py` and `pyproject.toml` together. They have
   drifted before.

If you add a third-party dependency, say so in the PR: nine of the ten engines
are stdlib-only and that is a feature people rely on.

## Tests

```bash
PYTHONPATH=src:vendor python -m unittest discover -s tests -q
```

CI runs exactly that on three operating systems and four Python versions. Tests
are `unittest`, not pytest — the workflow installs nothing but the package, so a
`import pytest` at the top of a test file turns every job red at collection
time. (This has happened. See 0.13.0.)

## What will be declined

- A rule that cannot point at a line and a reason. "This looks suspicious" is
  not a finding; "`USER root` in the final stage" is.
- A rule that duplicates another engine's question. Two engines may look at the
  same line — that is corroboration — but they must be answering different
  questions about it.
- Network calls during a scan. `seclint` audits a checkout that may be offline.
- A severity that only exists to be scary. Four levels, and `note` is for things
  a reviewer should know, not things that should fail a build.

## Reporting a false positive

Open an issue with the file (redacted), the rule id, and the line. False
positives are the main reason people turn a gate off, so they are treated as
bugs, not as opinions.