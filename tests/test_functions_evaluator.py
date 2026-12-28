# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Function registry and evaluator tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_ottlproof import functions
from baysoz_ottlproof.errors import OttlError
from baysoz_ottlproof.evaluator import EvalContext, StatementResult, TelemetryRecord, evaluate_statement
from baysoz_ottlproof.parser import parse_condition, parse_statement


def record() -> TelemetryRecord:
    return TelemetryRecord(
        witness_id="test",
        signal="logs",
        body="Authorization: Bearer AbCdEf123456",
        attributes={
            "http.method": "GET",
            "http.target": "/api/v1/users?id=42",
            "user.email": "alice@example.com",
            "nested": {"Authorization": "Bearer secret", "port": 8080},
            "items": ["a", "b", "c"],
        },
        resource={"service.name": "checkout", "deployment.token": "tok"},
    )


def run(source: str, context: str = "log", mode: str = "ignore") -> tuple[TelemetryRecord, StatementResult]:
    rec = record()
    result = evaluate_statement(parse_statement(source), rec, context, mode)
    return rec, result


def test_function_registry_size_and_arity() -> None:
    assert len(functions.FUNCTIONS) == 40
    for name, spec in functions.FUNCTIONS.items():
        assert spec.min_args >= 0
        assert spec.max_args >= spec.min_args
        assert name


def test_root_target_assignment_and_map_editors() -> None:
    rec, result = run('keep_keys(attributes, ["http.method", "nested"])')
    assert result.status == "applied"
    assert set(rec.attributes) == {"http.method", "nested"}
    rec, _ = run('keep_keys(resource, ["service.name"])')
    assert rec.resource == {"service.name": "checkout"}
    rec, _ = run('delete_matching_keys(attributes, "^user\\\\.")')
    assert "user.email" not in rec.attributes
    rec, _ = run('upsert(attributes["new"], 7)')
    assert rec.attributes["new"] == 7
    rec, _ = run('delete_key(attributes["new"])')
    assert "new" not in rec.attributes
    rec, _ = run('truncate_all(attributes, 3)')
    assert rec.attributes["http.method"] == "GET"
    rec, _ = run('limit(attributes, 1)')
    assert len(rec.attributes) == 1


def test_string_and_regex_editors() -> None:
    rec, _ = run('replace_pattern(body, "Bearer [A-Za-z0-9]+", "[REDACTED]")')
    assert rec.body == "Authorization: [REDACTED]"
    rec, _ = run('replace_all_patterns(attributes, "GET", "POST")')
    assert rec.attributes["http.method"] == "POST"
    rec, _ = run('set(body, "clean")')
    assert rec.body == "clean"


def test_flatten_and_converters() -> None:
    rec, _ = run('flatten(attributes, "", 2)')
    assert rec.attributes["nested.port"] == 8080
    rec, _ = run('set(attributes["upper"], ToUpperCase(attributes["http.method"]))')
    assert rec.attributes["upper"] == "GET"
    rec, _ = run('set(attributes["sha"], Sha256("abc"))')
    assert len(rec.attributes["sha"]) == 64
    rec, _ = run('set(attributes["parsed"], ParseJSON("{\\"a\\":1}"))')
    assert rec.attributes["parsed"] == {"a": 1}
    rec, _ = run('set(attributes["matched"], ExtractPatterns(body, "(?P<word>[A-Za-z]+)"))')
    assert rec.attributes["matched"] == {"word": "Authorization"}
    rec, _ = run('set(attributes["joined"], Concat("a", "-", "b"))')
    assert rec.attributes["joined"] == "a-b"
    rec, _ = run('set(attributes["len"], Len(attributes["items"]))')
    assert rec.attributes["len"] == 3
    rec, _ = run('set(attributes["idx"], Index(attributes["items"], 1))')
    assert rec.attributes["idx"] == "b"
    rec, _ = run('set(attributes["keys"], Keys(attributes["nested"]))')
    assert isinstance(rec.attributes["keys"], list)


@pytest.mark.parametrize(
    "expr",
    [
        'IsString(attributes["http.method"])',
        'IsInt(attributes["nested"]["port"])',
        'IsMap(attributes["nested"])',
        'IsList(attributes["items"])',
        'IsBool(true)',
        'IsDouble(1.5)',
        'IsEmpty("")',
        'IsNull(nil)',
        'Int("42")',
        'Double("1.25")',
        'String(42)',
        'Substr("abcdef", 1, 3)',
        'ToLowerCase("ABC")',
        'Trim("  x  ")',
        'TrimPrefix("pre-x", "pre-")',
        'TrimSuffix("x-suf", "-suf")',
        'HasPrefix("abc", "a")',
        'HasSuffix("abc", "c")',
        'Contains("abc", "b")',
        'Matches("abc", "^a")',
        'Split("a,b", ",")',
        'Values(attributes["nested"])',
    ],
)
def test_all_converters_return_typed_values(expr: str) -> None:
    rec, result = run(f'set(attributes["out"], {expr})')
    assert result.status == "applied", result.error_message
    assert "out" in rec.attributes


def test_where_condition_controls_statement() -> None:
    rec, result = run('set(attributes["hit"], true) where attributes["http.method"] == "GET"')
    assert result.status == "applied"
    assert rec.attributes["hit"] is True
    rec, result = run('set(attributes["miss"], true) where attributes["http.method"] == "POST"')
    assert result.status == "skipped"
    assert "miss" not in rec.attributes


@pytest.mark.parametrize(
    ("mode", "expected_status"),
    [("ignore", "error_swallowed"), ("silent", "error_swallowed"), ("propagate", "aborted")],
)
def test_error_modes(mode: str, expected_status: str) -> None:
    source = 'set(attributes["bad"], Int("not-an-int"))'
    rec = record()
    result = evaluate_statement(parse_statement(source), rec, "log", mode)
    assert result.status == expected_status
    assert result.error_code == "OTTL-CONVERT"
    assert "bad" not in rec.attributes


def test_nested_regex_quantifier_refused() -> None:
    _, result = run('set(attributes["x"], replace_pattern(attributes["http.method"], "(a+)+b", "c"))')
    assert result.error_code == "OTTL-REGEX-RISK"


def test_context_root_restrictions() -> None:
    ctx = EvalContext(record(), "metric")
    with pytest.raises(OttlError) as exc:
        ctx._root_container("body", parse_condition("body"))
    assert exc.value.code == "OTTL-CONTEXT"


def test_missing_path_sets_error_without_mutation() -> None:
    _, result = run('set(attributes["missing"]["child"], 1)')
    assert result.error_code == "OTTL-PATH"
