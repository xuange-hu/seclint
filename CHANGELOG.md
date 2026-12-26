# Changelog

## 0.13.2 — 2026-12-26

- Re-vendored `envlint` (0.3.0) and `composelint` (0.4.0):
  - `envlint`: quoted values may span lines; findings still point at the start
    line; a stray unclosed quote stays a one-line ENV011. New opt-in ENV030
    (`--check-ignored`) is not run by the dispatcher.
  - `composelint`: three new warning rules — CMP016 (unsafe `sysctls`),
    CMP017 (unlimited `ulimits`), CMP018 (`deploy` without memory/CPU limits).
- Self-scan against the committed baseline still reports 0 error / 0 warning
  (120 baseline entries, 2 note findings); 72 tests pass.

## 0.13.1 — 2026-12-15

- **First PyPI release**: `pip install seclint` now installs the dispatcher
  and all ten vendored engines as a wheel and sdist. `publish.yml` publishes on
  release via PyPI Trusted Publishing — no token in CI, nothing to rotate.
- Baselines survive midnights: time-relative wording in engine messages
  ("173 days ago", "17 days") is neutralised before fingerprinting, so a
  baseline written on Monday no longer explodes on Tuesday — the 0.13.0
  baseline did exactly that on its first cross-day CI run. Baseline format
  is now 2; older files are rejected loudly instead of silently matching
  nothing.
- `publish.yml` passes its workflow input through `env:`, never by `${{ }}`
  interpolation into a shell script — WF003 on our own gate, fixed by the
  rule it exists to enforce.
- `tests/conftest.py` bootstraps `src/` and `vendor/` onto `sys.path`, so a
  bare clone runs `python -m pytest` without installing anything first.
- The version is now single-sourced: `pyproject.toml` reads it dynamically
  from `seclint/__about__.py`, so the CLI banner and the wheel metadata can
  no longer drift apart.
- README: PyPI version badge, `pip install` first in the quick start, and
  absolute image URLs — relative paths render on GitHub but not on PyPI.

## 0.13.0 — 2026-12-14

- **`seclint.pyz`**: `tools/build_pyz.py` packs the dispatcher and the vendored
  engines into one executable zipapp, published with every release. `python3
  seclint.pyz scan .` works on a box with nothing installed, which is the one
  channel that needs no PyPI token.
- Inside the archive there is no `vendor/` directory to put on `PYTHONPATH`;
  `runner._env` now points at `<archive>.pyz/vendor`, which zipimport resolves
  as a directory. `doctor` reports all ten engines from inside the zip.
- The zipapp deliberately does not bundle PyYAML, so `workflowlint` says
  MISSING when it cannot import — printed, not hidden.
- 54 tests (`python -m unittest discover -s tests`), three of which build the
  archive and run it from `/`.

## 0.12.0 — 2026-12-14

- **`seclint init`** writes `.github/workflows/seclint.yml` — checkout, the
  action, SARIF upload, `fail-on: error`, all actions pinned. It refuses to
  overwrite an existing file (`--force` replaces), and prints the three steps
  that actually adopt it: scan, record a baseline if the repo already fails,
  commit both.
- Four new tests for `init`. The generated workflow is scanned by the tool in the same suite,
  so "the workflow we ship" cannot drift from "the workflow we recommend".

## 0.11.1 — 2026-12-14

- Vendor `workflowlint` 0.2.0 so the copied engine matches upstream. The
  dispatcher only calls `scan`, so nothing changes in the report; drift between
  a vendored copy and its repository is the thing this bump removes.

## 0.11.0 — 2026-12-14

- **`--format markdown`**, because the reviewer reads the pull request, not the
  terminal. One table row per finding, corroboration rendered as the list of
  engines that agree (in bold) instead of a glyph, pipes escaped, and a clean
  scan says so in one sentence.
- Four new tests for the Markdown rendering.

## 0.10.0 — 2026-12-14

- **Tenth engine: workflowlint** (`.github/workflows/*.y*ml`). The CI config is
  the one file in the repository that holds a token and a shell, so it belongs
  in the same report as the Dockerfile: `pull_request_target` and
  `workflow_run` checkouts of attacker-controlled refs, event payload and
  dispatch inputs interpolated straight into `run:`, `write-all`, mutable
  action refs next to `id-token: write`, self-hosted runners, artifacts of the
  whole workspace.
- PyYAML is now the only third-party dependency, pulled in by that engine.
  The other nine remain stdlib-only, and `seclint doctor` still reports each
  one separately.
- Fixtures gain a workflow file: 8 files / 59 findings (31 error, 9 warning,
  19 note), 28 corroborated.

## 0.9.0 — 2026-12-14

- **Ninth engine: sudolint** (`sudoers`, `/etc/sudoers.d/*`, `*sudoers`). The one
  file where a single word turns "ask for a password" into "no password ever":
  `NOPASSWD: ALL`, `(root) NOPASSWD:` over a wildcard path, `%sudo ALL=(ALL) ALL`.
  Fixtures now carry a three-line sudoers file, so the scan is 55 findings over
  7 files (was 50/6).
- Vendoring is still a copy of the package plus one registry row; nothing in the
  dispatcher knows sudolint exists.
- 52 tests (unchanged: the suite asserts behaviour, not engine count — except
  the one place that lists engines, which now includes `sudo`).

## 0.8.1 — 2026-12-14

- Directives take an optional reason: `# seclint: ignore ENV001 -- vendor sample,
  rotated`. It is parsed out, so the text report can tell you how many
  suppressions still lack one (`2 suppressed by inline directives (2 found, 1
  without a reason)`), and stderr says the same. Not enforced as a hard error —
  a gate that refuses to run because a comment is terse is a gate people disable.
- `—` (em dash) works as the separator too, because that is what gets typed in
  Chinese comments.
- 52 tests (was 49).

## 0.8.0 — 2026-12-14

- **Inline suppression** (`seclint: ignore RULE`, `ignore-next-line`,
  `ignore-file`). The baseline can only say "this repository already had these
  findings"; it cannot say "this line is intentional". A comment can, and it
  gets reviewed with the code. Rules take a comma list, `*`, or nothing (= all).
- Suppression is reported, never silent: the text report ends with
  `N suppressed by inline directives (M found, K unused)`, and the unused count
  also goes to stderr — a directive matching nothing is a stale ignore.
- `--no-inline-ignores` for a run that must not honour comments.
- JSON gains `inline_suppressed` / `inline_directives` / `inline_unused`; the
  MCP `scan` tool applies the same rules as the CLI, so an agent and a human
  read the same report.
- 49 tests (was 42).

## 0.7.0 — 2026-12-14

- `seclint scan --changed` (and `--since REV`): only the paths git reports as
  changed — the diff against HEAD, the index, and untracked files. A file that
  was just created is the one worth scanning, and it appears in none of the
  diffs without asking for it explicitly.
- Tree-scoped engines are skipped in that mode and named on stderr, so a partial
  scan cannot be mistaken for a full one.
- 42 tests (was 38).

## 0.6.0 — 2026-12-14

- `seclint diff OLD.sarif NEW.sarif` — what changed between two runs, with the
  same fingerprints the baseline uses, so moved lines are not new findings.
  Exit code follows *new* findings only. Closes #4.
- 38 tests (was 34).

## 0.5.0 — 2026-12-14

- Eighth engine: **envlint**. `.env` and `.env.*` files are now dispatched, so
  the one file format where a typo turns into "the variable does not exist" is
  covered. 50 findings in the fixtures, 28 corroborated (was 43/22).
- A `.env` line is now read by two engines: envlint judges its structure, the
  secrets sweep judges its value, and both land on the same line.

## 0.4.3 — 2026-12-14

- The composite action installs **from its own checkout** instead of `pip install
  seclint`, which fails for anyone who has not published to PyPI. `uses:
  xuange-hu/seclint@v0.4.3` now works on its own, on the ref you pinned.
- New `.github/workflows/action.yml` runs the action against the fixtures the way
  a stranger would, and asserts the SARIF is non-empty.
- Optional `upload-sarif` input wires the report into code scanning.

## 0.4.2 — 2026-12-14

- Vendored composelint 0.3.0: `<<: *anchor` merge keys and `extends:` are now
  resolved, so a compose service that inherits `privileged: true` from a shared
  base is reported inside `seclint scan` instead of passing as clean.

## 0.4.1 — 2026-12-14

Two failures the 0.4.0 run found in CI, both worth naming:

- SARIF: `tlslint` emits a rule tag twice, and GitHub rejects a document whose
  `properties.tags` repeats — the report was silently *not* uploaded. Merging now
  dedupes tags, with a test.
- The packaging job asserted "6 engines" from when there were six; it now runs
  `seclint doctor`, which is the only command that imports every engine and exits
  non-zero if one is missing. A count in a header is not a check.

## 0.4.0 — 2026-12-14

- `tls` engine: `tlslint` vendored, auditing `.pem` / `.crt` / `.der` without a
  network connection. On the fixture leaf it reports three errors that a
  certificate review would call by name: no subjectAltName, self-signed, and the
  CA bit set on a leaf.
- Vendor sync: `composelint` 0.2.0, which brings `--baseline` to the compose side
  as well.
- The `secrets` engine keeps reading key material; `tls` reads the certificate in
  the same file. They are allowed to disagree — that is a different question.

## 0.3.1 — 2026-12-14

- Vendor sync: `composelint` 0.1.0 + its accuracy pass. `/etc/localtime`,
  `/etc/hostname` and the other standard single-file mounts are no longer
  reported as host secrets, and the "no `user:`" note now says what it means
  (the uid is inherited from the image, so it moves when the tag moves).
- 38 tests upstream; the dispatcher needed no change, which is the point of
  keeping engines out of process.

## 0.3.0 — 2026-12-14

**Two formats now get three opinions, not one.**

- `compose` engine: `composelint` vendored. It brings fifteen rules of its own —
  privileged containers, mounted runtime sockets, bind-mounted `/etc`, database
  ports on `0.0.0.0` — and a YAML reader that keeps line numbers.
- Cross-engine corroboration is no longer a Dockerfile story: on a compose file,
  `docklint`, `composelint` and `secretsweep` independently object to the same
  `DB_PASSWORD` line. 22 of 39 findings on the fixtures are corroborated.
- The corroboration test now asserts the exact engine set behind a line, so a
  future engine cannot quietly drop out of the agreement.

## 0.2.0 — 2026-12-14

**Three engines now agree on the same line, and a real repository can adopt the gate.**

- `secrets` engine: `secretsweep` vendored, scanning every text file. On the
  bundled fixture, `layerlint`, `docklint` and `secretsweep` all flag the same
  `ENV DB_PASSWORD` line — the first three-way corroboration in the report.
- Support for engines that only write SARIF to a file (`--sarif PATH`) instead
  of stdout. `secretsweep` is one; the dispatcher uses a temp file per run.
- `--baseline` / `--write-baseline`: accept the findings a repository already
  has, report only what is new. Fingerprints are rule + file + message, so moving
  code around does not resurrect the baseline.
- Report: `N accepted by the baseline` in text, `summary.suppressed` in JSON,
  rule column capped so long ids no longer push every message off-axis.
- Engines that scan a directory now report the number of files they actually
  flagged instead of the number of files they were handed.
- 32 tests (was 26).

## 0.1.0 — 2026-12-13

First public cut: dispatch table, four engines (`layerlint`, `docklint`,
`sshdguard`, `cronlint`), URI re-anchoring, cross-engine corroboration,
text/json/SARIF output, `--fail-on` exit codes, MCP server, CI on three
platforms.
