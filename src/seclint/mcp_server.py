"""A single MCP server over the whole fleet.

Twenty-five engines each shipping their own MCP server means 25 processes and
several hundred tools an agent cannot choose between. One server, three tools,
and the dispatcher picks the engine — that is the usable interface.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from . import registry, report, runner, suppress
from .__about__ import __version__
from .discover import plan, toplevel
from .sarif import merge, relativize

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {
        "name": "seclint_scan",
        "description": (
            "Audit a file or directory with every installed engine. Returns a "
            "summary plus findings with file, line, rule id and which engine "
            "reported them; corroborated findings were flagged by more than one engine."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory to audit"},
                "fail_on": {
                    "type": "string",
                    "enum": ["note", "warning", "error", "none"],
                    "description": "Level that makes the scan fail (default error)",
                },
                "only": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Restrict to these engine names",
                },
            },
            "required": ["path"],
        },
    },
    {
        "name": "seclint_engines",
        "description": "List the engines in the fleet, the file patterns each one claims, and whether it imports.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "seclint_explain",
        "description": "Explain one finding: rule id, engine, why the line was reported and how to fix it.",
        "inputSchema": {
            "type": "object",
            "properties": {"rule": {"type": "string", "description": "Rule id, e.g. LYR502"}},
            "required": ["rule"],
        },
    },
]


def _tool_scan(arguments: dict[str, Any]) -> dict[str, Any]:
    target = Path(arguments.get("path", "."))
    if not target.exists():
        return {"error": f"no such path: {target}"}
    engines = registry.select(tuple(arguments.get("only") or ()))
    buckets, considered = plan([target], engines)
    matched = sum(len(files) for files in buckets.values())
    root = target if target.is_dir() else target.parent
    runs = runner.run_all(buckets, engines, root=root)
    anchor = toplevel(target) or Path.cwd()
    documents = [(item.engine.name, relativize(item.run, anchor)) for item in runs if item.run]
    document = merge(documents, version=__version__)
    # 与 CLI 同一套语义：内联注释优先于基线，agent 拿到的是"人已经声明过"的结论
    inline = suppress.apply(document, anchor)
    rows = [
        {"engine": item.engine.name, "files": item.file_count, "error": item.error}
        for item in runs
    ]
    payload = report.to_json(document, rows, __version__, 0, inline)
    payload["considered"] = considered
    payload["matched"] = matched
    payload["fail_on"] = arguments.get("fail_on", "error")
    payload["exit_code"] = report.exit_code(document, payload["fail_on"])
    return payload


def _tool_engines(_: dict[str, Any]) -> dict[str, Any]:
    return {
        "engines": [
            {
                "name": engine.name,
                "package": engine.module,
                "patterns": list(engine.patterns),
                "description": engine.description,
                "installed": runner.available(engine),
            }
            for engine in registry.ENGINES
        ]
    }


def _tool_explain(arguments: dict[str, Any]) -> dict[str, Any]:
    rule = (arguments.get("rule") or "").strip()
    if not rule:
        return {"error": "rule is required"}
    for engine in registry.ENGINES:
        prefix = "".join(character for character in rule if character.isalpha())[:3].upper()
        if not engine.name.upper().startswith(prefix[:1]):
            continue
        import subprocess

        result = subprocess.run(
            [sys.executable, "-m", engine.module, "explain", rule],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=runner._env(),
            timeout=60,
        )
        if result.returncode == 0 and result.stdout.strip():
            return {"engine": engine.name, "rule": rule, "text": result.stdout.strip()}
    return {"error": f"unknown rule id: {rule}"}


HANDLERS = {
    "seclint_scan": _tool_scan,
    "seclint_engines": _tool_engines,
    "seclint_explain": _tool_explain,
}


def _response(message_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "result": result}


def _error(message_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": message_id, "error": {"code": code, "message": message}}


def handle(message: dict[str, Any]) -> dict[str, Any] | None:
    method = message.get("method", "")
    message_id = message.get("id")

    if method == "initialize":
        return _response(
            message_id,
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "seclint", "version": __version__},
            },
        )
    if method in {"notifications/initialized", "initialized"}:
        return None
    if method == "ping":
        return _response(message_id, {})
    if method == "tools/list":
        return _response(message_id, {"tools": TOOLS})
    if method == "tools/call":
        params = message.get("params", {}) or {}
        name = params.get("name", "")
        handler = HANDLERS.get(name)
        if handler is None:
            return _error(message_id, -32601, f"unknown tool: {name}")
        try:
            payload = handler(params.get("arguments", {}) or {})
        except Exception as exc:  # a broken engine must not kill the session
            return _error(message_id, -32603, f"{type(exc).__name__}: {exc}")
        return _response(
            message_id,
            {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}], "isError": False},
        )
    if message_id is None:
        return None
    return _error(message_id, -32601, f"unknown method: {method}")


def _read_message(stream) -> dict[str, Any] | None:
    """Read one JSON-RPC message, newline framed or Content-Length framed."""
    line = stream.readline()
    if not line:
        return None
    text = line.decode("utf-8").strip() if isinstance(line, bytes) else line.strip()
    if not text:
        return _read_message(stream)
    if text.lower().startswith("content-length:"):
        try:
            length = int(text.split(":", 1)[1].strip())
        except ValueError:
            return None
        while True:
            header = stream.readline()
            if not header or not (header.decode("utf-8").strip() if isinstance(header, bytes) else header.strip()):
                break
        body = stream.read(length)
        if isinstance(body, bytes):
            body = body.decode("utf-8")
        return json.loads(body)
    return json.loads(text)


def serve() -> int:
    """Serve until stdin closes."""
    stream = sys.stdin.buffer if hasattr(sys.stdin, "buffer") else sys.stdin
    while True:
        try:
            message = _read_message(stream)
        except json.JSONDecodeError:
            break
        if message is None:
            break
        reply = handle(message)
        if reply is None:
            continue
        sys.stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())