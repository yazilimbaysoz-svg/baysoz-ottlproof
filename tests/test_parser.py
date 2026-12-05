import pytest

from baysoz_ottlproof.ast import (
    Binary,
    Call,
    EnumSymbol,
    Index,
    ListLit,
    Literal,
    MapLit,
    NotOp,
    Path,
    Unary,
)
from baysoz_ottlproof.lexer import OttlSyntaxError
from baysoz_ottlproof.parser import parse_statement


def test_editor_statement():
    statement = parse_statement('set(attributes["http.method"], "GET")')
    assert statement.editor is not None
    assert statement.editor.name == "set"
    assert len(statement.editor.args) == 2
    assert statement.condition is None


def test_where_condition():
    statement = parse_statement('delete_key(attributes, "k") where attributes["k"] != nil')
    assert statement.editor is not None
    assert isinstance(statement.condition, Binary)
    assert statement.condition.op == "!="


def test_condition_only_statement():
    statement = parse_statement('attributes["x"] == "y"')
    assert statement.editor is None
    assert isinstance(statement.condition, Binary)


def test_nested_path_and_index():
    statement = parse_statement('set(log.attributes["nested"]["values"], 1)')
    target = statement.editor.args[0].value
    assert isinstance(target, Path)
    assert [getattr(accessor, "name", "[]") for accessor in target.accessors] == [
        "attributes",
        "[]",
        "[]",
    ]


def test_converter_calls_and_postfix_index():
    statement = parse_statement('set(attributes["x"], Split(attributes["y"], ",")[1])')
    value = statement.editor.args[1].value
    assert isinstance(value, Index)
    assert isinstance(value.base, Call)
    assert value.base.name == "Split"


def test_list_and_map_literals():
    statement = parse_statement('set(attributes["x"], {"a": [1, 2, 3]})')
    value = statement.editor.args[1].value
    assert isinstance(value, MapLit)
    key, inner = value.pairs[0]
    assert isinstance(key, Literal)
    assert isinstance(inner, ListLit)
    assert len(inner.items) == 3


def test_math_precedence():
    statement = parse_statement('set(attributes["x"], 1 + 2 * 3)')
    value = statement.editor.args[1].value
    assert isinstance(value, Binary)
    assert value.op == "+"
    assert isinstance(value.right, Binary)
    assert value.right.op == "*"


def test_boolean_precedence():
    statement = parse_statement(
        "set(attributes[\"x\"], 1) where a == 1 or b == 2 and c == 3"
    )
    condition = statement.condition
    assert isinstance(condition, Binary)
    assert condition.op == "or"
    assert isinstance(condition.right, Binary)
    assert condition.right.op == "and"


def test_not_precedence():
    statement = parse_statement('set(attributes["x"], 1) where not kind == 1')
    condition = statement.condition
    assert isinstance(condition, NotOp)
    assert isinstance(condition.operand, Binary)


def test_unary_and_enum():
    statement = parse_statement('set(attributes["x"], -STATUS_CODE_ERROR)')
    value = statement.editor.args[1].value
    assert isinstance(value, Unary)
    assert isinstance(value.operand, EnumSymbol)


def test_named_arguments():
    statement = parse_statement('set(target=attributes["x"], value="y")')
    args = statement.editor.args
    assert [arg.name for arg in args] == ["target", "value"]


def test_lambda_expression():
    statement = parse_statement('set(attributes["x"], Map([1, 2], (v) => v + 1))')
    value = statement.editor.args[1].value
    assert isinstance(value, Call)
    assert value.args[1].value.__class__.__name__ == "Lambda"


def test_syntax_error_trailing_token():
    with pytest.raises(OttlSyntaxError):
        parse_statement('set(attributes["x"], 1) garbage')


def test_syntax_error_missing_paren():
    with pytest.raises(OttlSyntaxError):
        parse_statement('set(attributes["x"], 1')


def test_empty_statement_rejected():
    with pytest.raises(OttlSyntaxError):
        parse_statement("   ")


def test_where_requires_editor():
    with pytest.raises(OttlSyntaxError):
        parse_statement('attributes["x"] == "y" where true')
