"""Human output, and the flat JSON a script can consume.

The text report is deliberately boring: file, line, level, rule, engine,
message. In CI nobody reads the pretty version; locally everything else is
noise. The one thing worth a glyph is corroboration, because that changes how
much you should trust the line.
"""

from __future__ import annotations

from .sarif import LEVEL_ORDER, summarise

GLYPH = {"error": "E", "warning": "W", "note": "N", "none": "-"}


def _width(rows: list[str]) -> int:
    return max((len(row) for row in rows), default=0)


def findings_rows(findings: list[dict]) -> list[dict]:
    """Flatten SARIF results into the shape both renderers use."""
    rows = []
    for result in findings:
        properties = result.get("properties", {}) or {}
        location = (result.get("locations") or [{}])[0].get("physicalLocation", {}) or {}
        artifact = location.get("artifactLocation", {}) or {}
        region = location.get("region", {}) or {}
        rows.append(
            {
                "engine": properties.get("engine", ""),
                "rule": result.get("ruleId", ""),
                "level": result.get("level", "none"),
                "uri": artifact.get("uri", ""),
                "line": int(region.get("startLine", 0) or 0),
                "message": (result.get("message", {}) or {}).get("text", ""),
                "corroborated": bool(properties.get("corroborated")),
                "corroboration": properties.get("corroboration", []),
            }
        )
    return rows


def to_text(
    document: dict,
    engine_rows: list[dict],
    version: str,
    matched: int,
    considered: int,
    suppressed: int = 0,
    inline=None,
) -> str:
    rows = findings_rows(document["runs"][0]["results"])
    summary = summarise(document)
    out: list[str] = []
    out.append(f"seclint {version} · {len(engine_rows)} engines · {considered} files considered · {matched} matched")

    name_width = _width([row["engine"] for row in engine_rows] + ["engine"])
    for row in engine_rows:
        state = f"{row['findings']} findings"
        if row.get("error"):
            state = "error: " + row["error"].splitlines()[0]
        out.append(f"  {row['engine'].ljust(name_width)}  {row['files']:>3} files  {state}")

    if not rows:
        out.append("")
        out.append("no findings")
        return "\n".join(out)

    current = None
    rule_width = min(_width([row["rule"] for row in rows]), 14) + 2
    for row in rows:
        if row["uri"] != current:
            current = row["uri"]
            out.append("")
            out.append(current)
        mark = " ▲" if row["corroborated"] else "  "
        engine = row["engine"]
        message = row["message"].replace("\n", " ")
        if len(message) > 96:
            message = message[:93] + "..."
        # 规则名比列宽还长时 ljust 不再补空格，消息会直接粘在规则号后面
        rule_cell = row["rule"].ljust(rule_width) if len(row["rule"]) < rule_width else row["rule"] + " "
        out.append(
            f"  {row['line']:>4}  {GLYPH.get(row['level'], '?'):1}  "
            f"{rule_cell}{message}{mark} [{engine}]"
        )

    out.append("")
    levels = summary["by_level"]
    out.append(
        f"{summary['total']} findings "
        f"({levels['error']} error, {levels['warning']} warning, {levels['note']} note) · "
        f"{summary['corroborated']} corroborated · max {summary['max_level']}"
    )
    if suppressed:
        out.append(f"{suppressed} accepted by the baseline, not reported")
    if inline is not None and inline.suppressed:
        detail = f"{inline.suppressed} suppressed by inline directives ({inline.directives} found"
        if inline.unused:
            detail += f", {inline.unused} unused"
        if inline.unreasoned:
            detail += f", {inline.unreasoned} without a reason"
        out.append(detail + ")")
    return "\n".join(out)


def to_json(document: dict, engine_rows: list[dict], version: str, suppressed: int = 0, inline=None) -> dict:
    rows = findings_rows(document["runs"][0]["results"])
    summary = summarise(document)
    return {
        "tool": "seclint",
        "version": version,
        "summary": {
            "total": summary["total"],
            "by_level": summary["by_level"],
            "corroborated": summary["corroborated"],
            "max_level": summary["max_level"],
            "files": len(summary["files"]),
            "suppressed": suppressed,
            **(inline.as_dict() if inline is not None else {}),
        },
        "engines": engine_rows,
        "findings": rows,
    }


def exit_code(document: dict, fail_on: str) -> int:
    """1 when any finding reaches ``fail_on``, else 0."""
    if fail_on == "none":
        return 0
    threshold = LEVEL_ORDER.get(fail_on, LEVEL_ORDER["error"])
    for result in document["runs"][0]["results"]:
        if LEVEL_ORDER.get(result.get("level", "none"), 0) >= threshold:
            return 1
    return 0

def to_markdown(
    document: dict,
    engine_rows: list[dict],
    version: str,
    matched: int,
    considered: int,
    suppressed: int = 0,
    inline=None,
) -> str:
    """A report that survives a pull-request comment.

    The text format is for a terminal; this one is for the place where a
    reviewer actually reads it. Corroboration becomes a count in its own
    column instead of a glyph, because in markdown a ▲ is a footnote nobody
    hovers.
    """
    rows = findings_rows(document["runs"][0]["results"])
    summary = summarise(document)
    levels = summary["by_level"]

    out: list[str] = []
    out.append(f"### seclint {version}")
    out.append("")
    if not rows:
        out.append(f"No findings across {considered} file(s) checked by {len(engine_rows)} engine(s).")
        if suppressed:
            out.append("")
            out.append(f"_{suppressed} finding(s) accepted by the baseline._")
        return "\n".join(out)

    out.append(
        f"**{summary['total']} findings** — {levels['error']} error · {levels['warning']} warning · "
        f"{levels['note']} note · **{summary['corroborated']} corroborated** "
        f"(two or more engines agree on the same line). "
        f"{considered} file(s) considered, {matched} matched."
    )
    out.append("")
    out.append("| file | line | level | rule | message | engines |")
    out.append("| --- | ---: | --- | --- | --- | --- |")
    for row in rows:
        message = row["message"].replace("\n", " ").replace("|", "\\|")
        if len(message) > 120:
            message = message[:117] + "..."
        engines = ", ".join(row["corroboration"]) if row["corroborated"] else row["engine"]
        if row["corroborated"]:
            engines = f"**{engines}**"
        out.append(
            f"| `{row['uri']}` | {row['line']} | {row['level']} | `{row['rule']}` | {message} | {engines} |"
        )

    failed = [row for row in engine_rows if row.get("error")]
    if failed:
        out.append("")
        out.append("Engines that did not complete:")
        out.append("")
        for row in failed:
            first = row["error"].splitlines()[0]
            out.append(f"- `{row['engine']}` — {first}")

    if suppressed or (inline is not None and inline.suppressed):
        bits = []
        if suppressed:
            bits.append(f"{suppressed} accepted by the baseline")
        if inline is not None and inline.suppressed:
            bits.append(f"{inline.suppressed} suppressed by inline directives")
        out.append("")
        out.append("_" + "; ".join(bits) + "._")
    return "\n".join(out)
