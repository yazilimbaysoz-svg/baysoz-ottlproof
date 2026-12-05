from baysoz_ottlproof.analyzer import (
    AnalysisResult,
    Source,
    analyze_sources,
    analyze_text,
)
from baysoz_ottlproof.config import RawStatement
from baysoz_ottlproof.report import render_json, render_sarif, render_text


def rules(text: str, context: str = "auto") -> set[str]:
    return {diag.rule for diag in analyze_text(text, context=context).diagnostics}


def test_clean_statement():
    result = analyze_text('set(log.attributes["http.method"], "GET")')
    assert result.diagnostics == []
    assert result.worst() is None


def test_unknown_function():
    assert "OTTL001" in rules('frobnicate(log.attributes["x"], "y")')


def test_type_mismatch_assignment():
    assert "OTTL008" in rules('set(log.severity_number, "INFO")')


def test_condition_not_boolean():
    assert "OTTL013" in rules('set(log.attributes["x"], 1) where 1')


def test_constant_condition_warning():
    result = analyze_text('set(log.attributes["x"], "1") where false')
    assert [diag.rule for diag in result.diagnostics] == ["OTTL017"]
    assert result.diagnostics[0].severity == "warning"


def test_duplicate_target_warning():
    text = 'set(log.attributes["x"], "a")\nset(log.attributes["x"], "b")'
    result = analyze_text(text)
    assert [diag.rule for diag in result.diagnostics] == ["OTTL020"]
    assert result.diagnostics[0].severity == "warning"
    assert result.diagnostics[0].line == 2


def test_duplicate_target_same_value_is_clean():
    text = 'set(log.attributes["x"], "a")\nset(log.attributes["x"], "a")'
    assert analyze_text(text).diagnostics == []


def test_syntax_error():
    result = analyze_text('set(log.attributes["x"]')
    assert [diag.rule for diag in result.diagnostics] == ["OTTL021"]
    assert result.diagnostics[0].line == 1


def test_hardcoded_secret_is_flagged_without_leaking():
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    result = analyze_text(f'set(log.attributes["aws"], "{secret}")')
    assert [diag.rule for diag in result.diagnostics] == ["OTTL014"]
    assert secret not in result.diagnostics[0].message
    assert secret not in result.diagnostics[0].statement
    for report in (render_text(result), render_json(result), render_sarif(result)):
        assert secret not in report
        assert "[REDACTED]" in report


def test_multiple_secrets_are_fully_redacted():
    first = "AKIA" + "IOSFODNN7EXAMPLE"
    second = "ghp_" + "abcdefghijklmnopqrstuvwxyz012345"
    text = (
        f'set(log.attributes["a"], "{first}")\n'
        f'set(log.attributes["b"], "{second}")\n'
    )
    result = analyze_text(text)
    assert [diag.rule for diag in result.diagnostics] == ["OTTL014", "OTTL014"]
    for report in (render_text(result), render_json(result), render_sarif(result)):
        assert first not in report
        assert second not in report


def test_clean_secret_placeholder_is_allowed():
    assert rules('set(log.attributes["aws"], "[REDACTED]")') == set()


def test_context_conflict_detected():
    assert "OTTL016" in rules("set(log.body, span.name)")


def test_relative_span_hint_inference():
    result = analyze_text("set(status.code, STATUS_CODE_ERROR)")
    assert result.diagnostics == []


def test_explicit_context_rejects_foreign_root():
    assert "OTTL006" in rules('set(log.body, span.name)', context="log")


def test_read_only_metric_field():
    assert "OTTL007" in rules('set(metric.type, "sum")')


def test_context_restriction_on_clean_statement():
    assert "OTTL015" in rules("IsRootSpan()")


def test_result_counts_and_worst():
    text = (
        'set(log.attributes["x"], "1") where false\n'
        'frobnicate(log.attributes["y"])'
    )
    result = analyze_text(text)
    counts = result.counts()
    assert counts["error"] == 1
    assert counts["warning"] == 1
    assert result.worst() == "error"


def test_analyze_sources_multiple_files():
    sources = [
        Source("<a>", [RawStatement('set(log.attributes["x"], "y")', 1)]),
        Source("<b>", [RawStatement('frobnicate(log.attributes["x"])', 1)]),
    ]
    result = analyze_sources(sources)
    assert result.files == 2
    assert result.statements == 2
    assert {diag.uri for diag in result.diagnostics} == {"<b>"}


def test_min_severity_filter():
    text = 'set(log.attributes["x"], "1") where false'
    result = analyze_sources(
        [Source("<a>", [RawStatement(text, 1)])], min_severity="error"
    )
    assert result.diagnostics == []


def test_unknown_context_rejected():
    try:
        analyze_sources([], context="bogus")
    except ValueError as exc:
        assert "bogus" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_analysis_result_defaults():
    result = AnalysisResult()
    assert result.counts() == {"note": 0, "warning": 0, "error": 0}
