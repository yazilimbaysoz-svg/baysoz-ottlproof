import json
from pathlib import Path

from baysoz_ottlproof.analyzer import Source, analyze_sources, analyze_text
from baysoz_ottlproof.config import RawStatement, extract_collector_statements, split_statements
from baysoz_ottlproof.report import render_json, render_sarif
from baysoz_ottlproof.rules import RULES

FIXTURES = Path(__file__).parent / "fixtures"


def rules_of(text: str, context: str = "auto") -> set[str]:
    return {diag.rule for diag in analyze_text(text, context=context).diagnostics}


def test_clean_fixture_has_zero_findings():
    text = (FIXTURES / "clean.ottl").read_text(encoding="utf-8")
    result = analyze_sources([Source(uri="clean", statements=split_statements(text))])
    assert result.diagnostics == []
    assert result.statements == 10


def test_adversarial_fixture_rules():
    text = (FIXTURES / "adversarial.ottl").read_text(encoding="utf-8")
    result = analyze_text(text)
    found = {diag.rule for diag in result.diagnostics}
    expected = {
        "OTTL001",
        "OTTL002",
        "OTTL003",
        "OTTL004",
        "OTTL005",
        "OTTL006",
        "OTTL007",
        "OTTL008",
        "OTTL009",
        "OTTL010",
        "OTTL011",
        "OTTL012",
        "OTTL013",
        "OTTL015",
        "OTTL016",
        "OTTL017",
        "OTTL018",
        "OTTL019",
        "OTTL020",
        "OTTL021",
    }
    assert expected <= found
    assert "OTTL014" not in found


def test_every_rule_has_a_trigger():
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    triggers = {
        "OTTL001": ('frobnicate(log.attributes["x"])', "auto"),
        "OTTL002": ("set(log.body, Int())", "auto"),
        "OTTL003": ('set(log.body, Int(target=1, nope=2))', "auto"),
        "OTTL004": ('set(log.body, Split(1, ","))', "auto"),
        "OTTL005": ('delete_key("x", "y")', "auto"),
        "OTTL006": ("set(log.body, span.name)", "log"),
        "OTTL007": ('set(metric.type, "sum")', "auto"),
        "OTTL008": ('set(log.severity_number, "INFO")', "auto"),
        "OTTL009": ('set(log.body, IsMatch(log.attributes["x"], "("))', "auto"),
        "OTTL010": ("set(log.body, 1 + 1.5)", "auto"),
        "OTTL011": ("set(log.body, 10 / 0)", "auto"),
        "OTTL012": ("set(log.body, resource.attributes < resource.attributes)", "auto"),
        "OTTL013": ("set(log.body, 1) where 1", "auto"),
        "OTTL014": (f'set(log.attributes["aws"], "{secret}")', "auto"),
        "OTTL015": ("IsRootSpan()", "auto"),
        "OTTL016": ("set(log.body, span.name)", "auto"),
        "OTTL017": ('set(log.body, "1") where false', "auto"),
        "OTTL018": ('merge_maps(log.attributes, resource.attributes, "bogus")', "auto"),
        "OTTL019": ('set(log.body, IsMatch(log.attributes["x"], "(?=a)"))', "auto"),
        "OTTL020": ('set(log.attributes["x"], "a")\nset(log.attributes["x"], "b")', "auto"),
        "OTTL021": ("set(log.body", "auto"),
    }
    assert set(triggers) == set(RULES)
    for code, (statement, context) in triggers.items():
        assert code in rules_of(statement, context), code


def test_collector_yaml_extraction_end_to_end():
    text = (FIXTURES / "collector.yaml").read_text(encoding="utf-8")
    statements = extract_collector_statements(text)
    assert len(statements) == 3
    result = analyze_sources([Source(uri="collector.yaml", statements=statements)])
    assert result.diagnostics == []


def test_determinism_of_analysis_and_json():
    text = (FIXTURES / "adversarial.ottl").read_text(encoding="utf-8")
    first = analyze_text(text)
    second = analyze_text(text)
    first_key = [(d.rule, d.line, d.col, d.message) for d in first.diagnostics]
    second_key = [(d.rule, d.line, d.col, d.message) for d in second.diagnostics]
    assert first_key == second_key
    assert render_json(first) == render_json(second)
    assert render_sarif(first) == render_sarif(second)


def test_json_and_sarif_are_valid_json():
    text = (FIXTURES / "adversarial.ottl").read_text(encoding="utf-8")
    result = analyze_text(text)
    json.loads(render_json(result))
    sarif = json.loads(render_sarif(result))
    assert sarif["runs"][0]["tool"]["driver"]["organization"] == "Baysöz Labs"


def test_disjoint_clean_sources_have_no_cross_file_duplicates():
    sources = [
        Source("<a>", [RawStatement('set(log.attributes["x"], "a")', 1)]),
        Source("<b>", [RawStatement('set(log.attributes["x"], "b")', 1)]),
    ]
    result = analyze_sources(sources)
    assert result.diagnostics == []
