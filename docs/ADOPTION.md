# Using this on a real repo

Five recipes, shortest first. Everything here runs offline and needs no account.

## 1. One step in an existing workflow

```yaml
permissions:
  contents: read
  security-events: write   # only if you also set upload-sarif: true

steps:
  - uses: actions/checkout@v4
  - uses: xuange-hu/seclint@v1
    with:
      path: .
      fail-on: error
      output: seclint.sarif
      upload-sarif: "true"
```

The action installs itself from its own checkout, so there is no `pip install`
step and no package index to trust.

## 2. Scan only the parts you own

`--only` takes engine names; `doctor` prints the list.

```bash
pip install git+https://github.com/xuange-hu/seclint@v1
seclint doctor
seclint scan deploy/ --only compose --only dockerfile --fail-on warning
```

## 3. Turn it on without fixing everything first

A baseline records today's findings; from then on only *new* ones count.

```bash
seclint scan . --fail-on none --write-baseline .seclint-baseline.json
git add .seclint-baseline.json
seclint scan . --baseline .seclint-baseline.json --fail-on error
```

The fingerprint is `sha1(rule | uri | normalized message)`, with no line number,
so moving code around does not resurrect a suppressed finding.

## 3a. Keep the gate fast on a big repository

```bash
seclint scan . --changed --since origin/main --fail-on error
```

File-scoped engines only, on the paths the diff touched. Run the full scan on a
schedule; run the fast one on every push.

## 3b. Prove that a refactor did not make it worse

```bash
seclint scan . --format sarif -o before.sarif --fail-on none --quiet
# … change things …
seclint scan . --format sarif -o after.sarif --fail-on none --quiet
seclint diff before.sarif after.sarif --fail-on-new error
```

## 4. Read the corroboration column, not the finding count

Two engines agreeing on the same file and line is a different claim from one
engine's opinion. In text output that is the `+` column; in SARIF it is
`properties.corroborated` and the `seclint.corroborated` rule tag.

```bash
seclint scan . --format json | jq '.summary'
# { "findings": 43, "corroborated": 22, "by_engine": {...} }
```

## 5. Pick it apart before you trust it

```bash
git clone https://github.com/xuange-hu/seclint && cd seclint
python -m unittest discover -s tests      # 34 tests
seclint scan tests/fixtures --fail-on none # 43 findings, 22 corroborated
```

Every engine is vendored source in `vendor/`. Read it; if a rule is wrong, the
wrong line is in this repository and not behind a service.
