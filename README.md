# seclint

**One command that runs every config auditor you have and merges the evidence into one SARIF report.**

[![CI](https://github.com/xuange-hu/seclint/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/seclint/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/seclint.svg?color=blue)](https://pypi.org/project/seclint/)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-orange)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

![seclint: dispatch by file name, one process per engine, merge, corroborate](https://raw.githubusercontent.com/xuange-hu/seclint/main/docs/img/fleet.svg)

Your `Dockerfile`, your `sshd_config` and your `crontab` each deserve a specialist
linter — and each already has one. What nobody has is the thing that runs them
together and tells you **which findings two independent parsers agree on**.

`seclint` is that dispatcher. One command, one report, one exit code for CI.

```console
$ seclint scan .
seclint 0.13.1 · 10 engines · 8 files considered · 10 matched
  secrets       3 files   4 findings
  dockerfile    1 files   6 findings
  container     2 files  10 findings
  compose       1 files   8 findings
  env           1 files   5 findings
  tls           1 files   4 findings
  sshd          1 files   6 findings
  sudo          1 files   5 findings
  cron          1 files   7 findings
  workflow      1 files   4 findings

tests/fixtures/.env
     2  E  ENV001   `DB_PASSWORD` holds a literal secret; a .env is a file on disk and in every backup ▲ [env]
     2  N  ENV008   `DB_PASSWORD` uses the `export` prefix, which most loaders keep as part of the key ▲ [env]
     2  N  db-password-assignment  Database password assignment (entropy=2.81) ▲ [secrets]
     3  W  ENV002   `DB_PASSWORD` was already set on line 2; the last one wins ▲ [env]

tests/fixtures/docker-compose.yml
     4  E  DRC001   service `api` is privileged: all capabilities and host devices ▲ [container]
     4  E  CMP001   `privileged: true` gives the container every capability and every host device ▲ [compose]
     8  E  DRC007   service `api` sets DB_PASSWORD to a literal value ▲ [container]
     8  E  CMP009   `DB_PASSWORD` holds a literal secret in the compose file ▲ [compose]
     8  N  db-password-assignment  Database password assignment (entropy=3.68) ▲ [secrets]

59 findings (31 error, 9 warning, 19 note) · 28 corroborated · max error
```

`▲` means **corroborated**: engines that share no code, no parser and no rule
table flagged the same byte position. Line 8 is the interesting one —
`docklint`, `composelint` and `secretsweep` all object to the same
`DB_PASSWORD: ...`, and lines 4 and 6 get a second opinion too. In a review you
read the corroborated lines first, and the 13 notes last.

## At scale

`docker/awesome-compose`, cloned shallow and scanned on one core:

```text
seclint scan /tmp/awc --fail-on none
997 findings (179 error, 180 warning, 638 note) · 684 corroborated
real 0m6.2s   ·  39 compose files, 35 Dockerfiles
```

Six seconds for a repository whose whole point is being copy-pasted. Most of the
volume is notes; the errors are literal database passwords and published ports,
which is what that repository is full of by design — a demo, not a deployment.

## It runs on itself

`selfscan` in CI runs all ten engines over this repository and gates on a
committed `.seclint-baseline.json`. The fixtures are deliberately broken and are
recorded; anything new fails the build. A scanner that cannot be pointed at
itself is a scanner nobody should trust.

## How this differs from the scanner you already run

Checkov, Trivy and zizmor are better than this at what they do, and if one of
them already covers your files, use it. The difference is the shape of the
output:

| | one tool, many checks | seclint |
|---|---|---|
| rule logic | reimplemented from scratch | the existing single-purpose auditors, unmodified |
| a finding | one tool's opinion | marked when two engines agree on file + line |
| adding a check | patch the monolith | vendor a package, add one registry line |
| trust | read the whole tool | read ~300 lines per engine |

You get fewer rules than a monolith and a smaller install; what you get instead
is a second opinion on every finding, printed next to the first one.
The full side-by-side — including which tool to use instead of this one — is in
[docs/COMPARISON.md](docs/COMPARISON.md).

## Why this exists

Full argument, including what this tool does *not* do better than trivy or checkov: [docs/WHY.md](docs/WHY.md).

Rule quality is a solved-ish problem — `checkov`, `trivy`, `gitleaks` and
`zizmor` are excellent. What is still missing is the **last mile**:

- you have twelve single-purpose auditors and no single command,
- each one has its own output format, so nothing can be gated on together,
- running them all in CI costs twelve steps and twelve artifacts,
- and an AI agent gets twelve MCP servers and several hundred tools to choose from.

`seclint` is deliberately not another rule engine. It is the dispatcher, the
merge layer and the one tool an agent can call.

## Quick start

```bash
# install from PyPI — dispatcher plus all ten engines
pip install seclint
seclint scan .

# or from a checkout, nothing to install
PYTHONPATH=src:vendor python3 -m seclint scan .
```

In CI, the action installs itself from its own checkout:

```yaml
- uses: xuange-hu/seclint@v1
  with:
    fail-on: error
```

**No install at all.** Every release carries `seclint.pyz`, the whole dispatcher
in one file:

```bash
curl -sSL -o seclint.pyz https://github.com/xuange-hu/seclint/releases/latest/download/seclint.pyz
python3 seclint.pyz scan .
```

That archive carries the nine stdlib-only engines. `workflowlint` (the one that
needs PyYAML) reports as `MISSING` in `seclint doctor` unless PyYAML is
importable — the fact is printed rather than hidden, and the other nine still
run.

Or let it write that workflow for you:

```bash
seclint init            # writes .github/workflows/seclint.yml, refuses to overwrite
```

More recipes: [docs/ADOPTION.md](docs/ADOPTION.md).

The merger and the report layer are standard library only. The ten engines are
vendored source, and nine of them are stdlib-only too — `workflowlint` is the
one that needs PyYAML.

```bash
seclint scan .                                   # text report
seclint scan . --format sarif -o seclint.sarif   # GitHub code scanning input
seclint scan . --format json                     # machine readable
seclint scan . --format markdown -o comment.md   # paste into a pull request
seclint scan . --fail-on error --quiet           # CI gate, exit code only
seclint scan . --only container --only sshd      # restrict engines
seclint engines                                  # what is installed, what it claims
seclint doctor                                   # does every engine import
seclint mcp                                      # MCP server on stdio
```

Exit codes: `0` clean at or above the `--fail-on` level, `1` findings at or
above it, `2` usage error (typo'd engine name fails loudly instead of silently
scanning nothing).

## Engines

| name | package | claims | scope |
| --- | --- | --- | --- |
| `dockerfile` | [layerlint](https://github.com/xuange-hu/layerlint) | Dockerfile, Containerfile | per file |
| `container` | [docklint](https://github.com/xuange-hu/docklint) | Dockerfile, compose, `.dockerignore` | whole tree |
| `compose` | [composelint](https://github.com/xuange-hu/composelint) | `docker-compose*.yml`, `compose*.yml` | per file |
| `secrets` | [secretsweep](https://github.com/xuange-hu/secretsweep) | every text file | whole tree |
| `env` | [envlint](https://github.com/xuange-hu/envlint) | `.env`, `.env.*` | per file |
| `tls` | [tlslint](https://github.com/xuange-hu/tlslint) | `*.pem`, `*.crt`, `*.der` | per file |
| `sshd` | [sshdguard](https://github.com/xuange-hu/sshdguard) | `sshd_config` and friends | per file |
| `sudo` | [sudolint](https://github.com/xuange-hu/sudolint) | `sudoers`, `/etc/sudoers.d/*` | per file |
| `cron` | [cronlint](https://github.com/xuange-hu/cronlint) | `crontab`, `/etc/cron.d/*` | per file |
| `workflow` | [workflowlint](https://github.com/xuange-hu/workflowlint) | `.github/workflows/*.y*ml` | per file |

Ten shipped, more in [docs/ROADMAP.md](docs/ROADMAP.md). Adding one is a copy of
the package into `vendor/` plus one row in `registry.py` — see
[docs/engines.md](docs/engines.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

The overlap is on purpose, and it now spans two formats. Three engines read a
Dockerfile (`layerlint`, `docklint`, `secretsweep`) and three read a compose
file (`docklint`, `composelint`, `secretsweep`), and a `.env` is read by two
(`envlint`, `secretsweep`) — one judging the structure, one the value, landing on
the same line. That is what makes corroboration a measured fact rather than a
promise.

## Only the files this PR touched

```bash
seclint scan . --changed              # uncommitted + staged + untracked
seclint scan . --changed --since origin/main
```

Six seconds is fine for a demo tree and not fine for a monorepo on every push.
`--changed` asks git what moved — including files that are not tracked yet, which
is where a freshly created `.env` lives — and hands the file-scoped engines only
those paths. Tree-scoped engines (`secrets`, `container`) are skipped and said so
in a line on stderr, because a partial tree scan that looks complete is worse
than no scan.

## Did this change make it worse

```console
$ seclint diff before.sarif after.sarif
before.sarif -> after.sarif
  added 1 · fixed 12 · unchanged 30
  new:
    + CMP009  deploy/compose.yml:31  `DB_PASSWORD` holds a literal secret in the compose file [compose]
$ echo $?
1
```

`--baseline` answers "is this allowed to ship". `diff` answers a different
question — twelve findings gone and one error arrived is progress that still
fails the gate, and it should. Fingerprints ignore line numbers, so a refactor
that moves code is not a diff of noise. Exit code follows *new* findings only:
`--fail-on-new error|warning|note|none`.

## Adopting it on a repo that already fails

Forty pre-existing findings means the gate is off forever. Record them once, and
from then on only new findings count:

```bash
seclint scan . --write-baseline .seclint-baseline.json --fail-on none   # accept today
seclint scan . --baseline .seclint-baseline.json --fail-on error        # gate from now on
```

A finding is identified by rule, file and message — **not** by line, so
reformatting a file or inserting a line above does not resurrect the whole
baseline. Commit the JSON, review it in pull requests like any other file.

## Suppressing one line, not one file

A baseline is a file-level statement ("this repo already had 110 findings"). It
cannot express "this line is fine, and the reason is here". So a comment is
enough, and it travels with the code review:

```bash
DB_PASSWORD=${VAULT_REF}    # seclint: ignore ENV001,secretsweep:db-password-assignment
```

```dockerfile
# seclint: ignore-next-line LYR401
ENV BUILD_TOKEN=placeholder
```

```conf
# seclint: ignore-file SHD006          (only this file, only this rule)
# seclint: ignore-file                 (this file, every rule — say why in the comment above)
```

Three forms, three scopes: same line, next line, whole file. Rules may be a
comma list, `*`, or omitted to mean "everything here". Add `-- why` (or `— why`)
and the reason is kept with the directive, because "ignored" without a reason is
indistinguishable from "forgotten" a month later.

The part that matters more than the feature: **suppression is never silent**.

```text
59 findings (31 error, 9 warning, 19 note) · 28 corroborated · max error
2 suppressed by inline directives (3 found, 2 unused, 1 without a reason)
```

The unused count goes to stderr as well, because a directive that matches
nothing is a stale ignore — a rule id that was renamed, or a line that moved.
A scanner whose ignore list silently stops matching is a scanner that silently
stops working. `--no-inline-ignores` turns the whole mechanism off for a run.

## How it works

```
scan ──► discover.walk        one tree walk, noise directories skipped
     ──► registry.select     file name decides the owner
     ──► runner.run_all      one subprocess per file, engines in parallel
     ──► sarif.merge         dedupe within an engine, corroborate across engines
     ──► report              text · json · sarif, plus the exit code
```

Three decisions worth knowing:

**Engines are never imported.** They are invoked as `python -m <pkg> scan …`,
so a crash, a hang or a bad `sys.exit` in one auditor costs one file, not the
run. It also means any engine can be upgraded on its own schedule. Both SARIF
transports are supported — stdout for most, `--sarif PATH` for engines that only
know how to write a file (`secretsweep` is one).

**URIs are re-anchored before merging.** `layerlint` prints a bare file name,
`docklint` prints paths relative to the directory it scanned. Both are right and
neither can be merged directly, so the dispatcher rewrites every URI from the
path it actually passed in. Without this step corroboration silently reports
zero — there is a test for exactly that ([`tests/test_cli.py`](tests/test_cli.py)).

**Deduplication and corroboration are different operations.** Two findings from
one engine with the same rule, file, line and message are one finding. Two
findings from two engines on the same file and line are two findings, marked
`corroborated`. Flattening those together would delete the most useful signal
in the report.

## GitHub Actions

```yaml
- uses: xuange-hu/seclint@v1
  with:
    path: .
    fail-on: error
    format: sarif
    output: seclint.sarif

- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: seclint.sarif
```

## MCP

One server, three tools, instead of one server per auditor:

```bash
seclint mcp
```

- `seclint_scan` — audit a path, return a summary and every finding with the
  engine that reported it and whether it was corroborated
- `seclint_engines` — what is in the fleet and what each one claims
- `seclint_explain` — why a specific rule fired and how to fix it

Both newline-delimited and `Content-Length` framing are handled, so it works with
clients that speak either.

## What this is not

- **Not a new rule set.** Rule depth belongs to the upstream engines; `seclint`
  ships no rules of its own.
- **Not a replacement for `trivy` or `checkov`.** It is the layer that runs
  whatever you already trust and gives you one gate.
- **Corroboration needs overlap.** With only non-overlapping engines it degrades
  to a clean union — useful, but not the point. Adding a second engine per
  category is what makes it pay off.
- **The baseline is a blunt instrument.** It accepts a whole finding, not a
  reason. If you need "why is this accepted", the suppression comments in
  [docs/ROADMAP.md](docs/ROADMAP.md) are the next step.

## License

MIT — see [LICENSE](LICENSE). Changelog: [CHANGELOG.md](CHANGELOG.md).

中文说明见 [README_CN.md](README_CN.md)。