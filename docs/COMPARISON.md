# Where seclint fits

Most repositories that care about configuration already run something. This page
is the honest answer to "why not just use that", including the cases where you
should.

## The one-sentence difference

`trivy` asks *"is this known-vulnerable?"*, `gitleaks` asks *"was a secret ever
committed?"*, `semgrep` asks *"does this code match a bad pattern?"*. `seclint`
asks *"is this **file** written the way its own manual says to write it?"* — and
it asks ten different manuals at once, because the answer for `sshd_config`,
`Dockerfile`, `.env`, `sudoers`, `crontab` and `.github/workflows/*.yml` is not
the same question.

The second difference is the output: one report where a line that two engines
independently object to is marked as such. That cross-check is the product; the
individual rules are commodity.

## Side by side

| | trivy | gitleaks | semgrep | checkov | hadolint | seclint |
| --- | --- | --- | --- | --- | --- | --- |
| CVE database | yes | — | — | — | — | **no** |
| git history | — | **yes** | — | — | — | no (see `gitscrub`) |
| certs, `sshd`, `sudoers`, `crontab` | — | — | — | — | — | **yes** |
| Dockerfile / compose | yes (misconfig) | — | — | yes | Dockerfile only | yes |
| `pull_request_target` injection | partial | — | — | yes (policies) | — | yes |
| Cross-engine corroboration on one line | — | — | — | — | — | **yes** |
| Third-party dependencies | many | binary | many | many | binary | **PyYAML, nothing else** |
| Runs offline on a checkout | needs DB | yes | yes | yes | yes | yes |
| Install | binary | binary | binary/pip | pip | binary | one `pip install` or one `.pyz` |

Empty cells mean "not that tool's job", not "that tool is bad".

## Use them together

The intended shape is a pipeline where each tool answers its own question and
none of them is asked to answer someone else's:

```yaml
- uses: xuange-hu/seclint@v0.13.0      # file-by-file config audit
  with: { path: ., fail-on: error, output: seclint.sarif }
- uses: gitleaks/gitleaks-action@...   # history
- uses: aquasecurity/trivy-action@...  # CVEs
```

All three write SARIF, so they land in the same code-scanning view and a
reviewer sees one list. `seclint diff old.sarif new.sarif` works on any SARIF,
not only its own.

## What seclint is not

- **Not a vulnerability scanner.** No CVE feed, no package resolution, no
  version comparison. `FROM python:3.9` is flagged for being an unpinned tag,
  not for being old.
- **Not a secret-history tool.** `secrets` reads the working tree. A credential
  that was deleted two years ago is `gitscrub`'s job.
- **Not a linter for your language.** It does not parse Python or Go. `semgrep`
  and your compiler do that better.
- **Not a policy engine with a compliance mapping.** There are no CIS/PCI
  numbers attached to rules. Mapping findings to a control set is a product
  decision this project has not made.
- **Not a hosted service.** There is no dashboard, no account, no telemetry.

## Why ten engines and not one

Because the files do not share a shape. A `.env` line is a key and a value; a
`sudoers` line is a privilege grant; a workflow is a graph of triggers and jobs.
One parser for all of them would be a parser for none of them. Keeping each
auditor as its own process and merging only the reports means an engine can be
replaced without touching the others. Twice in this fleet that mattered: a
compose engine that silently missed `<<: *anchor` merges was fixed by syncing
`vendor/composelint`, and the composite action, which had been installing from
PyPI and therefore failing for everyone, was fixed by changing one line in
`action.yml`.