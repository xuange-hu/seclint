"""Which engine owns which file.

This table is the whole product idea in one data structure: a file name decides
an auditor, and no one has to remember that ``sshd_config`` belongs to
``sshdguard`` while ``crontab`` belongs to ``cronlint``.

Adding an engine means copying its package into ``vendor/`` and adding one
``Engine`` row here. Nothing else in the codebase needs to know it exists.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass


@dataclass(frozen=True)
class Engine:
    """One vendored auditor the dispatcher can run."""

    name: str
    """Stable short name used by ``--only`` and in reports, e.g. ``dockerfile``."""

    module: str
    """Import name of the package and of its ``python -m`` entry point."""

    patterns: tuple[str, ...]
    """Glob patterns matched against the repository-relative path and the basename."""

    description: str
    command: tuple[str, ...] = ("scan", "{path}", "--sarif")
    """Argument template; ``{path}`` is replaced with the file or directory to scan."""

    scope: str = "file"
    """``file``: one process per owned file. ``dir``: one process over the whole root."""

    category: str = "generic"
    upstream: str = ""

    def matches(self, relative_path: str) -> bool:
        base = relative_path.rsplit("/", 1)[-1]
        for pattern in self.patterns:
            if fnmatch.fnmatchcase(relative_path, pattern):
                return True
            if fnmatch.fnmatchcase(base, pattern):
                return True
        return False


ENGINES: tuple[Engine, ...] = (
    Engine(
        name="secrets",
        module="secretsweep",
        patterns=(),
        description="Credential sweep over every text file: token shapes, entropy, placeholders",
        command=("scan", "{path}", "--sarif", "{sarif}"),
        scope="dir",
        category="secrets",
        upstream="https://github.com/xuange-hu/secretsweep",
    ),
    Engine(
        name="dockerfile",
        module="layerlint",
        patterns=("Dockerfile", "Dockerfile.*", "*.Dockerfile", "Containerfile"),
        description="Layer-aware Dockerfile audit: does this rm actually shrink the image",
        command=("scan", "{path}", "--sarif", "-"),
        category="container",
        upstream="https://github.com/xuange-hu/layerlint",
    ),
    Engine(
        name="container",
        module="docklint",
        patterns=("Dockerfile", "Dockerfile.*", "*.Dockerfile", "Containerfile", "docker-compose*.yml", "docker-compose*.yaml", "compose.y*ml", ".dockerignore"),
        description="Docker/compose hardening: privileged mode, host mounts, piped installers",
        command=("scan", "{path}", "--format", "sarif", "--fail-on", "none"),
        scope="dir",
        category="container",
        upstream="https://github.com/xuange-hu/docklint",
    ),
    Engine(
        name="compose",
        module="composelint",
        patterns=("docker-compose*.yml", "docker-compose*.yaml", "compose*.yml", "compose*.yaml"),
        description="compose hardening: privileged, mounted sockets, host binds, plaintext secrets",
        command=("scan", "{path}", "--format", "sarif", "--fail-on", "none"),
        category="container",
        upstream="https://github.com/xuange-hu/composelint",
    ),
    Engine(
        name="env",
        module="envlint",
        patterns=(".env", ".env.*", "*.env"),
        description="dotenv audit: export prefixes, duplicate keys, unquoted values, credentials in URLs",
        command=("scan", "{path}", "--format", "sarif", "--fail-on", "none"),
        category="secrets",
        upstream="https://github.com/xuange-hu/envlint",
    ),
    Engine(
        name="tls",
        module="tlslint",
        patterns=("*.pem", "*.crt", "*.cer", "*.der"),
        description="Certificate audit: subjectAltName, expiry, CA bit, key size, chain",
        command=("cert", "{path}", "--sarif", "{sarif}"),
        category="tls",
        upstream="https://github.com/xuange-hu/tlslint",
    ),
    Engine(
        name="sshd",
        module="sshdguard",
        patterns=("sshd_config", "sshd_config.*", "*sshd_config"),
        description="sshd_config audit: first-obtained-value-wins and Match scope",
        category="linux",
        upstream="https://github.com/xuange-hu/sshdguard",
    ),
    Engine(
        name="sudo",
        module="sudolint",
        patterns=("sudoers", "sudoers.d/*", "*sudoers"),
        description="sudoers audit: NOPASSWD on ALL, unescaped wildcards, alias expansion, effective tags",
        command=("scan", "{path}", "--sarif"),
        category="linux",
        upstream="https://github.com/xuange-hu/sudolint",
    ),
    Engine(
        name="cron",
        module="cronlint",
        patterns=("crontab", "crontab.*", "*.crontab", "*cron.d/*"),
        description="crontab audit: five-field parsing, command injection, privilege",
        category="linux",
        upstream="https://github.com/xuange-hu/cronlint",
    ),
    Engine(
        name="workflow",
        module="workflowlint",
        patterns=(
            ".github/workflows/*.yml",
            ".github/workflows/*.yaml",
            "*/.github/workflows/*.yml",
            "*/.github/workflows/*.yaml",
        ),
        description="GitHub Actions audit: pr_target/workflow_run checkouts, script injection, OIDC next to mutable refs",
        command=("scan", "{path}", "--sarif", "-", "--fail-on", "none"),
        category="ci",
        upstream="https://github.com/xuange-hu/workflowlint",
    ),
)

BY_NAME: dict[str, Engine] = {engine.name: engine for engine in ENGINES}


def select(only: tuple[str, ...] | list[str] | None = None) -> tuple[Engine, ...]:
    """Return the engines requested by ``only``, or all of them.

    Unknown names raise so a typo in CI fails loudly instead of silently
    scanning nothing.
    """
    if not only:
        return ENGINES
    unknown = [name for name in only if name not in BY_NAME]
    if unknown:
        raise KeyError(f"unknown engine(s): {', '.join(unknown)}; known: {', '.join(BY_NAME)}")
    return tuple(BY_NAME[name] for name in only)