"""The rules.

Each one is written as a function that yields :class:`Finding` objects, so a
rule can emit several findings for one service (one per mounted socket, one per
dangerous capability) and still point at the exact line.

The rule text is deliberately concrete: what an attacker gains. A finding that
says "consider hardening this" teaches nothing and gets suppressed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, Iterator, List

from .model import Compose, Service

ERROR = "error"
WARNING = "warning"
NOTE = "note"

LEVEL_RANK = {"note": 1, "warning": 2, "error": 3}


@dataclass
class Finding:
    rule: str
    level: str
    line: int
    service: str
    message: str
    fix: str


@dataclass
class Rule:
    id: str
    level: str
    title: str
    fix: str
    check: Callable[[Service], Iterator[Finding]]


# --- helpers ---------------------------------------------------------------

_SAFE_CAPS = {"CHOWN", "SETUID", "SETGID", "DAC_OVERRIDE", "NET_BIND_SERVICE", "KILL"}
_DANGEROUS_CAPS = {"SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH"}

_SECRET_KEY = re.compile(
    r"(PASSWORD|PASSWD|SECRET|TOKEN|APIKEY|API_KEY|PRIVATE_KEY|ACCESS_KEY|"
    r"CREDENTIAL|AUTH_KEY|SIGNING_KEY|ENCRYPTION_KEY)",
    re.IGNORECASE,
)
_PLACEHOLDER = re.compile(
    r"(\$\{|\$[A-Z_]+|change[_-]?me|replace|example|your[_-]|placeholder|xxxx|"
    r"<[^>]*>|^\s*$|^none$|^null$|\*{3,})",
    re.IGNORECASE,
)

_SENSITIVE_PORTS = {2375: "docker daemon", 2376: "docker daemon", 5432: "postgres",
                    3306: "mysql", 6379: "redis", 27017: "mongo", 9200: "elasticsearch",
                    11211: "memcached"}

_SENSITIVE_HOST_PATHS = ("/etc", "/var/run", "/run", "/root", "/boot", "/proc", "/sys",
                         ".ssh", "/var/lib/docker")

# Standard single-file mounts that are single files for a reason: the container
# needs the host's clock, hostname or resolver, and there is no secret in them.
_BENIGN_HOST_FILES = {"/etc/localtime", "/etc/timezone", "/etc/hosts", "/etc/hostname",
                      "/etc/resolv.conf"}


def _finding(rule: str, level: str, line: int, service: str, message: str, fix: str) -> Finding:
    return Finding(rule, level, line, service, message, fix)


# --- rules -----------------------------------------------------------------

def privileged(service: Service) -> Iterator[Finding]:
    if service.flag("privileged"):
        yield _finding(
            "CMP001", ERROR, service.line_of("privileged"), service.name,
            "`privileged: true` gives the container every capability and every host device; "
            "escaping it is one `mount` away.",
            "Drop `privileged`, then add back only the `cap_add` entries the service proves it needs.",
        )


def runtime_socket(service: Service) -> Iterator[Finding]:
    for mount in service.mounts:
        if "docker.sock" in mount.source or "containerd.sock" in mount.source:
            yield _finding(
                "CMP002", ERROR, mount.line, service.name,
                f"the host runtime socket is mounted ({mount.source}); whoever controls this "
                f"container controls the host daemon.",
                "Remove the mount. If the service must talk to Docker, give it a scoped proxy "
                "(docker-socket-proxy) allowlisted to the endpoints it uses.",
            )


def host_root_mount(service: Service) -> Iterator[Finding]:
    for mount in service.mounts:
        if mount.source.rstrip("/") in ("", ".") and mount.target == "/":
            continue  # named volume spelled oddly; not a host path
        if mount.source == "/" or mount.source == "//":
            yield _finding(
                "CMP003", ERROR, mount.line, service.name,
                "the host filesystem root is bind-mounted into the container.",
                "Mount the one directory the service needs, read-only where possible.",
            )


def host_network(service: Service) -> Iterator[Finding]:
    if service.network_mode == "host":
        yield _finding(
            "CMP004", WARNING, service.line_of("network_mode"), service.name,
            "`network_mode: host` removes network isolation: the container can reach every "
            "loopback-only service on the host.",
            "Use a bridge network and publish only the ports that must be reachable.",
        )


def host_pid_ipc(service: Service) -> Iterator[Finding]:
    for key in ("pid", "ipc"):
        if service.text(key).strip() == "host":
            yield _finding(
                "CMP005", WARNING, service.line_of(key), service.name,
                f"`{key}: host` shares the host namespace; the container can see and signal "
                f"processes outside it.",
                "Remove the share unless the service is a debugging tool that requires it.",
            )


def dangerous_capabilities(service: Service) -> Iterator[Finding]:
    for capability in service.capabilities:
        text = capability.as_text()
        name = text.strip().upper().removeprefix("CAP_")
        if name in _DANGEROUS_CAPS:
            line = capability.line
            yield _finding(
                "CMP006", ERROR, line, service.name,
                f"`cap_add: {name}` is close to `privileged` — it grants "
                f"{'full control' if name in ('ALL', 'SYS_ADMIN') else 'a containment-breaking ability'}.",
                f"Remove {name}. If it is genuinely needed, document why in a comment next to it.",
            )
        elif name not in _SAFE_CAPS and name:
            yield _finding(
                "CMP006", NOTE, capability.line, service.name,
                f"`cap_add: {name}` is not in the known-safe list; confirm the service needs it.",
                "Keep a comment with the reason so the next reader does not re-litigate it.",
            )


def no_new_privileges(service: Service) -> Iterator[Finding]:
    options = {opt.strip().replace("=", ":") for opt in service.security_opt}
    if "no-new-privileges:true" in options or "no-new-privileges" in options:
        return
    yield _finding(
        "CMP007", WARNING, service.line_of("security_opt"), service.name,
        "without `no-new-privileges:true`, a setuid binary inside the image can raise "
        "privileges after the process dropped them.",
        "Add `security_opt: [no-new-privileges:true]`.",
    )


def mutable_image(service: Service) -> Iterator[Finding]:
    image = service.image
    if not image:
        return
    last = image.rsplit("/", 1)[-1]
    pinned = "@sha256:" in image
    if pinned:
        return
    if ":" not in last or last.endswith(":latest"):
        yield _finding(
            "CMP008", WARNING, service.line_of("image"), service.name,
            f"image `{image}` is not pinned to a version; the bytes you reviewed are not the "
            f"bytes that will run next week.",
            "Pin a version tag, and ideally a digest (`image:tag@sha256:...`).",
        )


def plaintext_secret(service: Service) -> Iterator[Finding]:
    for entry in service.environment:
        if not _SECRET_KEY.search(entry.key) or not entry.has_value:
            continue
        if entry.key.upper().endswith("_FILE"):
            continue  # the *_FILE convention names a path, which is the fix, not the bug
        if entry.value.strip().startswith(("/", "./", "file:", "~/")):
            continue
        if _PLACEHOLDER.search(entry.value):
            continue
        yield _finding(
            "CMP009", ERROR, entry.line, service.name,
            f"`{entry.key}` holds a literal secret in the compose file; it lands in image "
            f"config, in `docker inspect`, and in the git history.",
            "Use `secrets:` (file or external) or an env_file that is gitignored.",
        )


def exposed_sensitive_port(service: Service) -> Iterator[Finding]:
    for port in service.ports:
        if not port.public:
            continue
        for number in (port.published, port.target):
            if number in _SENSITIVE_PORTS:
                yield _finding(
                    "CMP010", WARNING, port.line, service.name,
                    f"{_SENSITIVE_PORTS[number]} is published on every interface "
                    f"({port.raw}); it is reachable from the LAN, not just the host.",
                    "Bind it to loopback (`127.0.0.1:5432:5432`) or keep it on the internal "
                    "network with no `ports:` entry.",
                )
                break


def sensitive_bind(service: Service) -> Iterator[Finding]:
    for mount in service.mounts:
        if not mount.is_bind or mount.source.endswith(".sock"):
            continue  # CMP002 owns runtime sockets; two findings for one byte is noise
        if mount.source in _BENIGN_HOST_FILES:
            continue  # clock, hostname, resolver: no secrets behind these
        for prefix in _SENSITIVE_HOST_PATHS:
            if mount.source == prefix or mount.source.startswith(prefix + "/"):
                writable = not mount.raw.endswith(":ro")
                yield _finding(
                    "CMP011", ERROR if writable else WARNING, mount.line, service.name,
                    f"host path `{mount.source}` is mounted {'read-write' if writable else 'read-only'}; "
                    f"a compromised process can "
                    f"{'rewrite host config' if writable else 'read host secrets'}.",
                    "Mount the narrowest path, add `:ro`, or copy the file in at build time.",
                )


def runs_as_root(service: Service) -> Iterator[Finding]:
    user = service.user
    if user in ("root", "0", "0:0", "root:root"):
        yield _finding(
            "CMP012", WARNING, service.line_of("user"), service.name,
            f"the service is explicitly run as `{user}`.",
            "Set `user: \"1000:1000\"` (or the image's non-root user) and chown the volumes.",
        )
    elif not user:
        yield _finding(
            "CMP012", NOTE, service.line_of("image"), service.name,
            "no `user:` — the uid is whatever the image defaults to, so the answer changes "
            "silently when the tag does.",
            "Set `user:` explicitly so the answer does not depend on a tag you might bump.",
        )


def no_healthcheck(service: Service) -> Iterator[Finding]:
    if service.present("healthcheck"):
        return
    yield _finding(
        "CMP013", NOTE, service.node.line, service.name,
        "no healthcheck; a wedged process and a working one look identical to the orchestrator.",
        "Add a `healthcheck` with a real endpoint or command check.",
    )


def writable_rootfs(service: Service) -> Iterator[Finding]:
    if service.flag("read_only"):
        return
    yield _finding(
        "CMP014", NOTE, service.node.line, service.name,
        "the container filesystem is writable, so a compromised process can drop a payload "
        "on disk.",
        "Add `read_only: true` plus a `tmpfs: [/tmp]` for the paths that must be writable.",
    )


def devices(service: Service) -> Iterator[Finding]:
    for device in service.devices:
        yield _finding(
            "CMP015", WARNING, service.node.get("devices").line, service.name,
            f"host device passed through (`{device}`); devices are kernel surfaces, not files.",
            "Pass through a single device node, or use a purpose-built sidecar.",
        )


def unsafe_sysctls(service: Service) -> Iterator[Finding]:
    node = service.node.get("sysctls")
    if node is None:
        return
    entries = []
    if node.kind == "mapping":
        for key, child in node.items():
            entries.append((key, child.as_text().strip(), child.line))
    else:
        for child in node.as_list():
            text = child.as_text()
            key, _, value = text.partition("=")
            entries.append((key.strip(), value.strip(), child.line))
    for key, value, line in entries:
        lowered = key.lower()
        forwarding = lowered == "net.ipv4.ip_forward" and value.lower() not in ("0", "false", "no", "")
        if lowered.startswith("kernel.") or forwarding:
            yield _finding(
                "CMP016", WARNING, line, service.name,
                f"`sysctls: {key}={value}` writes a kernel/network knob from inside the container; "
                f"`kernel.*` is host-global and IP forwarding turns the container into a router "
                f"for every network it can reach.",
                "Drop the sysctl. If the service genuinely needs it, run it on a dedicated host "
                "with a comment that says why.",
            )


def unlimited_ulimits(service: Service) -> Iterator[Finding]:
    node = service.node.get("ulimits")
    if node is None or node.kind != "mapping":
        return
    for name, child in node.items():
        offending = []
        if child.kind == "mapping":
            for _, value_node in child.items():
                if value_node.as_text().strip().lower() in ("-1", "unlimited"):
                    offending.append(value_node.line)
        elif child.as_text().strip().lower() in ("-1", "unlimited"):
            offending.append(child.line)
        for line in offending:
            yield _finding(
                "CMP017", WARNING, line, service.name,
                f"`ulimits: {name}` is unlimited; the ceiling that caps a fork bomb or fd "
                f"exhaustion is removed for this container.",
                f"Set a finite `{name}` limit (soft and hard) so one runaway process cannot "
                f"starve the host.",
            )


def no_resource_limits(service: Service) -> Iterator[Finding]:
    deploy = service.node.get("deploy")
    if deploy is None or deploy.kind != "mapping":
        return
    resources = deploy.get("resources")
    limits = resources.get("limits") if resources is not None and resources.kind == "mapping" else None
    if limits is not None and limits.kind == "mapping":
        if limits.get("memory") is not None or limits.get("cpus") is not None:
            return
        line = limits.line
    else:
        if service.present("mem_limit") or service.present("cpus"):
            return  # the non-deploy compose keys set the same ceiling
        line = resources.line if resources is not None else deploy.line
    yield _finding(
        "CMP018", WARNING, line, service.name,
        "`deploy.resources.limits` sets no memory or CPU ceiling; one runaway container can "
        "starve every other service on the host.",
        "Add `deploy.resources.limits` with at least `memory` (and `cpus`) so the kernel can "
        "contain a leak or a fork storm.",
    )


RULE_ORDER: List[Rule] = [
    Rule("CMP001", ERROR, "privileged container", "cap_add only what is needed", privileged),
    Rule("CMP002", ERROR, "runtime socket mounted", "drop the mount", runtime_socket),
    Rule("CMP003", ERROR, "host root mounted", "mount one directory", host_root_mount),
    Rule("CMP004", WARNING, "host network namespace", "bridge network", host_network),
    Rule("CMP005", WARNING, "host pid/ipc namespace", "drop the share", host_pid_ipc),
    Rule("CMP006", ERROR, "dangerous capability", "remove the capability", dangerous_capabilities),
    Rule("CMP007", WARNING, "no-new-privileges missing", "add security_opt", no_new_privileges),
    Rule("CMP008", WARNING, "mutable image tag", "pin tag and digest", mutable_image),
    Rule("CMP009", ERROR, "plaintext secret in environment", "use secrets", plaintext_secret),
    Rule("CMP010", WARNING, "sensitive port exposed", "bind to loopback", exposed_sensitive_port),
    Rule("CMP011", ERROR, "sensitive host path mounted", "narrow the mount", sensitive_bind),
    Rule("CMP012", WARNING, "runs as root", "set user", runs_as_root),
    Rule("CMP013", NOTE, "no healthcheck", "add healthcheck", no_healthcheck),
    Rule("CMP014", NOTE, "writable root filesystem", "read_only + tmpfs", writable_rootfs),
    Rule("CMP015", WARNING, "host device passed through", "drop the device", devices),
    Rule("CMP016", WARNING, "unsafe sysctl", "drop kernel/forwarding sysctls", unsafe_sysctls),
    Rule("CMP017", WARNING, "unlimited ulimit", "set a finite limit", unlimited_ulimits),
    Rule("CMP018", WARNING, "no resource limits", "set deploy.resources.limits", no_resource_limits),
]

RULES: Dict[str, Rule] = {rule.id: rule for rule in RULE_ORDER}


def scan(compose: Compose, only: List[str] | None = None) -> List[Finding]:
    findings: List[Finding] = []
    wanted = {item.upper() for item in only} if only else None
    for rule in RULE_ORDER:
        if wanted and rule.id not in wanted:
            continue
        for service in compose.services.values():
            findings.extend(rule.check(service))
    findings.sort(key=lambda item: (item.line, item.rule))
    return findings


def counts(findings: List[Finding]) -> Dict[str, int]:
    result = {ERROR: 0, WARNING: 0, NOTE: 0}
    for finding in findings:
        result[finding.level] = result.get(finding.level, 0) + 1
    return result