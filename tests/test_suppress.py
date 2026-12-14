from __future__ import annotations

from pathlib import Path

from seclint import suppress


def _doc(*items: tuple[str, int, str]) -> dict:
    results = []
    for uri, line, rule in items:
        results.append(
            {
                "ruleId": rule,
                "level": "error",
                "message": {"text": rule},
                "locations": [
                    {"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}
                ],
            }
        )
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "seclint"}}, "results": results}]}


def test_line_directive_only_removes_the_named_rule(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text("A=1   # seclint: ignore ENV001\n", encoding="utf-8")
    doc = _doc(("a.env", 1, "ENV001"), ("a.env", 1, "ENV008"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 1
    assert [r["ruleId"] for r in doc["runs"][0]["results"]] == ["ENV008"]


def test_next_line_directive_targets_the_following_line(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "# seclint: ignore-next-line LYR401\nENV TOKEN=abc\nENV OTHER=def\n", encoding="utf-8"
    )
    doc = _doc(("Dockerfile", 2, "LYR401"), ("Dockerfile", 3, "LYR401"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 1
    assert [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in doc["runs"][0]["results"]] == [3]


def test_file_directive_without_rules_removes_everything_in_that_file(tmp_path: Path) -> None:
    (tmp_path / "x.conf").write_text("# seclint: ignore-file\n", encoding="utf-8")
    doc = _doc(("x.conf", 1, "A1"), ("x.conf", 9, "B2"), ("y.conf", 1, "A1"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 2
    assert len(doc["runs"][0]["results"]) == 1


def test_directive_that_matches_nothing_is_counted_as_unused(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("# seclint: ignore RULE-THAT-GONE\nx = 1\n", encoding="utf-8")
    doc = _doc(("a.py", 2, "SOMETHING"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 0
    assert summary.directives == 1
    assert summary.unused == 1


def test_disabled_leaves_the_document_untouched(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text("A=1  # seclint: ignore ENV001\n", encoding="utf-8")
    doc = _doc(("a.env", 1, "ENV001"))
    summary = suppress.apply(doc, tmp_path, enabled=False)
    assert summary.enabled is False
    assert summary.suppressed == 0
    assert len(doc["runs"][0]["results"]) == 1


def test_file_without_directives_is_not_read_twice(tmp_path: Path) -> None:
    doc = _doc(("missing.env", 1, "ENV001"), ("missing.env", 2, "ENV002"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 0
    assert summary.directives == 0


def test_rule_list_and_wildcard(tmp_path: Path) -> None:
    (tmp_path / "z.env").write_text("A=1  # seclint: ignore ENV001, ENV002\nB=2  # seclint: ignore *\n", encoding="utf-8")
    doc = _doc(("z.env", 1, "ENV001"), ("z.env", 1, "ENV003"), ("z.env", 2, "ANYTHING"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 2
    assert [r["ruleId"] for r in doc["runs"][0]["results"]] == ["ENV003"]


def test_reason_after_double_dash_is_captured(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text("A=1  # seclint: ignore ENV001 -- vendor sample, rotated\n", encoding="utf-8")
    directives = suppress.parse((tmp_path / "a.env").read_text(encoding="utf-8"))
    assert directives[0].rules == {"ENV001"}
    assert directives[0].reason == "vendor sample, rotated"


def test_em_dash_reason_without_rules_means_all_rules(tmp_path: Path) -> None:
    (tmp_path / "gen.conf").write_text("# seclint: ignore-file — 生成文件，不予评估\n", encoding="utf-8")
    doc = _doc(("gen.conf", 1, "X1"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 1
    assert summary.unreasoned == 0


def test_missing_reason_is_counted_not_fatal(tmp_path: Path) -> None:
    (tmp_path / "a.env").write_text("A=1  # seclint: ignore ENV001\n", encoding="utf-8")
    doc = _doc(("a.env", 1, "ENV001"))
    summary = suppress.apply(doc, tmp_path)
    assert summary.suppressed == 1
    assert summary.unreasoned == 1
