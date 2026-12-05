import json

from baysoz_ottlproof.analyzer import analyze_text
from baysoz_ottlproof.report import render, render_json, render_sarif, render_text


def dirty_result():
    return analyze_text('frobnicate(log.attributes["x"])')


def clean_result():
    return analyze_text('set(log.attributes["x"], "y")')


def test_text_clean():
    output = render_text(clean_result())
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output
    assert "PASS" in output


def test_text_dirty_contains_rule():
    output = render_text(dirty_result())
    assert "OTTL001" in output
    assert "unknown-function" not in output
    assert "Unknown OTTL function" in output
    assert "help:" in output


def test_json_structure():
    payload = json.loads(render_json(dirty_result()))
    assert payload["tool"]["vendor"]["email"] == "baysozlabs@proton.me"
    assert payload["tool"]["name"] == "baysoz-ottlproof"
    assert payload["summary"]["errors"] == 1
    assert payload["summary"]["status"] == "fail"
    diagnostic = payload["diagnostics"][0]
    assert diagnostic["rule"] == "OTTL001"
    assert diagnostic["location"]["line"] == 1


def test_json_clean_status():
    payload = json.loads(render_json(clean_result()))
    assert payload["summary"]["status"] == "pass"
    assert payload["diagnostics"] == []


def test_sarif_structure():
    payload = json.loads(render_sarif(dirty_result()))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["tool"]["driver"]["rules"][0]["id"] == "OTTL001"
    result = run["results"][0]
    assert result["ruleId"] == "OTTL001"
    assert result["level"] == "error"
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["startLine"] == 1


def test_sarif_clean():
    payload = json.loads(render_sarif(clean_result()))
    assert payload["runs"][0]["results"] == []
    assert payload["runs"][0]["tool"]["driver"]["rules"] == []


def test_render_dispatch_and_error():
    assert "PASS" in render(clean_result(), "text")
    assert json.loads(render(clean_result(), "json"))["tool"]["name"]
    try:
        render(clean_result(), "yaml")
    except ValueError as exc:
        assert "yaml" in str(exc)
    else:
        raise AssertionError("expected ValueError")
