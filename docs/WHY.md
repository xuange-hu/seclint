# Why this exists

There is no shortage of config linters. `trivy config`, `checkov`, `hadolint`,
`zizmor`, `gitleaks`, `actionlint` — every format has a specialist, several are
excellent, and most are written in Go or Rust and install in one line.

So the honest question is not "what does seclint check that trivy does not".
It checks less. The question is why running the specialists together is worth a
tool, and that answer is in what a merged report can say that five separate
reports cannot.

## The experiment

Take one directory with a deliberately bad `Dockerfile`, a compose file, a
`crontab`, an `sshd_config` and a leaf certificate. Run eight auditors over it
and merge the results.

```console
$ seclint scan .
seclint 0.10.0 · 10 engines · 8 files considered · 10 matched
  secrets       2 files   2 findings
  dockerfile    1 files   6 findings
  container     2 files  10 findings
  compose       1 files   8 findings
  tls           1 files   4 findings
  sshd          1 files   6 findings
  cron          1 files   7 findings

43 findings (22 error, 7 warning, 14 note) · 22 corroborated · max error
```

Forty-three findings is too many to act on. Twenty-two is still a lot. But the
corroborated ones — the lines two or more independent parsers pointed at — are a
short list, and that list is where the actual bug is:

```text
tests/fixtures/Dockerfile
     3  E  LYR401   'DB_PASSWORD' holds credential material by its name. ▲ [dockerfile]
     3  E  DRL012   ENV DB_PASSWORD holds a literal value that will be visible in the image config ▲ [container]
     3  N  db-password-assignment  Database password assignment (entropy=3.68) ▲ [secrets]
```

`layerlint` reads layers. `docklint` reads Docker semantics. `secretsweep` reads
byte entropy. They share no code, no parser and no rule table. When all three
object to the same line, the probability that the line is fine is low enough to
skip the argument.

That is the entire product: **agreement as a relevance signal.**

## Why not just run the five linters in a shell script

You can, and for a while that is exactly what people do. It stops working at the
third linter, for reasons that are not about coverage:

- **Different output formats.** One writes text, one JSON, one SARIF, one exits
  1 on warnings and one exits 0 on errors unless told otherwise.
- **Different file selection.** Every linter decides for itself which files it
  recognises, usually by extension, so `sshd_config` is either skipped silently
  or parsed as something else.
- **No cross-checking.** Five separate reports cannot tell you that two of them
  agree. Corroboration is a property of the merge, not of any engine.
- **Five CI categories.** In GitHub code scanning each upload is its own
  category; five cats and no way to sort by "things more than one tool believes".

A dispatcher is the boring middleware that fixes exactly those four things, and
nothing else.

## Why the engines are not imported

The obvious design is one process, import everything, call functions. It is
faster and it is worse:

- An engine that raises at import time takes the whole run down.
- An engine that calls `sys.exit` takes the whole run down.
- An engine that writes to stdout breaks the report.
- Two engines with the same module name cannot coexist.
- Upgrading one engine means releasing the dispatcher.

Invoking `python -m <engine> scan …` costs about 80 ms per file and buys all of
that back. When `composelint` needed an accuracy fix after being run against real
files, the dispatcher changed by one `vendor/` copy — no code, no release logic.

## Why line numbers are worth a parser

`composelint` ships a ~300-line YAML subset reader instead of depending on
PyYAML. The reason is not dependency purity, it is that PyYAML parses correctly
and then throws away the line number, and **a finding without a line number is a
rumour**. The same reasoning applies to the whole fleet: every engine carries the
line, the byte offset or the certificate field that proves its claim.

This is also why the reader raises `line 12: expected 'key: value'` instead of
guessing. A scanner that silently misreads a file reports on a file nobody has.

## What this project will not do

- **Write its own rules.** Rule depth belongs to the engines. A dispatcher that
  grows rules becomes a mediocre linter with a plugin system.
- **Score files.** A "security score" is a number that gets gamed and then
  ignored. Counts by level, and the corroborated list, are enough.
- **Host a dashboard.** The output is SARIF; GitHub already renders it, and a
  dashboard nobody opens is a liability with a login form.

## Where it is weak, stated plainly

- Eight engines is not much of a fleet. Two categories (sshd, cron) have exactly
  one opinion, so corroboration cannot happen there at all.
- The overlap is thin outside containers: three engines meet on a Dockerfile and
  a compose file, one on everything else.
- Baseline handling treats every accepted finding the same, because there is no
  suppression comment yet — the reason an accepted finding exists lives in the
  commit message, not next to the line.
- No PyPI release yet, so installation is a git URL. That is a real adoption tax
  and it is next on the roadmap.

None of that is a reason to wait. The report is correct today on the files it
reads, it says which findings two parsers agree on, and it fails the build on the
ones that matter.