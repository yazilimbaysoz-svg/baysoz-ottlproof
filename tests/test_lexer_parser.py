# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Lexer and parser tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import pytest

from baysoz_ottlproof.ast_nodes import BinaryExpr, CallExpr, PathExpr, UnaryExpr
from baysoz_ottlproof.errors import OttlError
from baysoz_ottlproof.lexer import tokenize
from baysoz_ottlproof.parser import parse_condition, parse_statement


def test_tokenize_positions_and_escapes() -> None:
    tokens = tokenize('set(attributes["a\\nb"], "x\\"y") where true')
    assert tokens[0].kind == "IDENT" and tokens[0].value == "set"
    assert any(t.kind == "OP" and t.value == "where" for t in tokens)
    assert any(t.kind == "STRING" and t.value == "a\nb" for t in tokens)
    assert any(t.kind == "STRING" and t.value == 'x"y' for t in tokens)
    assert tokens[-1].kind == "EOF"


def test_tokenize_rejects_bad_escape_and_unterminated_string() -> None:
    with pytest.raises(OttlError) as exc:
        tokenize('set(attributes["x"], "bad\\q")')
    assert exc.value.code == "OTTL-SYNTAX"
    with pytest.raises(OttlError):
        tokenize('set(attributes["x"], "unterminated)')
    with pytest.raises(OttlError) as exc:
        tokenize('set(attributes["a\nb"], "ok")')
    assert exc.value.code == "OTTL-SYNTAX"


def test_nested_parens_trigger_depth_guard() -> None:
    source = "set(attributes[\"deep\"], " + "(" * 30 + '"a"' + ")" * 30 + ")"
    with pytest.raises(OttlError) as exc:
        parse_statement(source)
    assert exc.value.code == "OTTL-DEPTH"


def test_trailing_comma_in_call_and_statement_rejected() -> None:
    with pytest.raises(OttlError) as exc:
        parse_statement('set(attributes["a"], "b",)')
    assert exc.value.code == "OTTL-SYNTAX"
    with pytest.raises(OttlError):
        parse_statement('set(attributes["a"], "b"),')


def test_where_clause_and_complex_condition() -> None:
    statement = parse_statement(
        'set(attributes["safe"], true) where '
        'not (attributes["method"] == "GET" or Matches(attributes["path"], "^/admin"))'
    )
    assert isinstance(statement.expr, CallExpr)
    assert statement.expr.name == "set"
    assert isinstance(statement.condition, UnaryExpr)
    assert statement.condition.op == "not"
    assert isinstance(statement.condition.operand, BinaryExpr)
    assert statement.source.startswith("set(")


def test_path_segments_and_index() -> None:
    expr = parse_condition('attributes["headers"][0]["Authorization"] == "x"')
    assert isinstance(expr, BinaryExpr)
    assert isinstance(expr.left, PathExpr)
    assert expr.left.root == "attributes"
    assert expr.left.segments == ("headers", 0, "Authorization")


def test_literals_lists_and_maps() -> None:
    parsed = parse_statement('set(attributes["a"], {"k": [1, 2.5, true, false, nil]})')
    assert isinstance(parsed.expr, CallExpr)
    assert len(parsed.expr.args) == 2


def test_token_budget_and_source_length() -> None:
    with pytest.raises(OttlError) as exc:
        tokenize("x" * 20000)
    assert exc.value.code == "OTTL-COMPLEXITY"
    with pytest.raises(OttlError) as exc:
        tokenize("(" * 200 + "true" + ")" * 200)
    assert exc.value.code == "OTTL-DEPTH"


def test_unbalanced_delimiters() -> None:
    with pytest.raises(OttlError) as exc:
        tokenize('set(attributes["a"], "b"))')
    assert exc.value.code == "OTTL-SYNTAX"
