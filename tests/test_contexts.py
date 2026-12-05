import pytest

from baysoz_ottlproof.ast import FieldAccess, IndexAccess, Loc, Path
from baysoz_ottlproof.contexts import (
    ENUM_SYMBOLS,
    PathError,
    infer_context,
    resolve,
)
from baysoz_ottlproof.parser import parse_statement
from baysoz_ottlproof import types


def path_of(statement_text: str) -> Path:
    statement = parse_statement(statement_text)
    return statement.editor.args[0].value


def test_span_name():
    resolved = resolve(path_of("set(span.name, \"x\")"), "span")
    assert resolved.type == types.STRING
    assert resolved.identity == ("span", "name")


def test_relative_status_code_enum():
    resolved = resolve(path_of("set(status.code, 1)"), "span")
    assert resolved.type == types.INT
    assert resolved.enum_group == "status_code"


def test_map_index_is_dynamic():
    resolved = resolve(path_of('set(span.attributes["x"], 1)'), "span")
    assert resolved.type == types.ANY


def test_resource_attributes_from_log():
    resolved = resolve(path_of('set(resource.attributes["x"], 1)'), "log")
    assert resolved.type == types.ANY
    assert resolved.identity[:2] == ("resource", "attributes")


def test_unknown_field():
    with pytest.raises(PathError):
        resolve(path_of('set(span.nope, 1)'), "span")


def test_unknown_root():
    with pytest.raises(PathError):
        resolve(path_of('set(mystery.field, 1)'), "log")


def test_wrong_context_root():
    with pytest.raises(PathError):
        resolve(path_of("set(span.name, 1)"), "log")


def test_metric_read_only():
    resolved = resolve(path_of('set(metric.type, "sum")'), "metric")
    assert resolved.read_only is True


def test_index_object_rejected():
    with pytest.raises(PathError):
        resolve(path_of("set(span.status[0], 1)"), "span")


def test_index_string_rejected():
    with pytest.raises(PathError):
        resolve(path_of("set(span.name[0], 1)"), "span")


def test_cache_is_open():
    resolved = resolve(path_of('set(cache["x"].anything, 1)'), "log")
    assert resolved.type == types.ANY


def test_enum_registry_has_expected_symbols():
    assert ENUM_SYMBOLS["SPAN_KIND_SERVER"] == ("span_kind", 2)
    assert ENUM_SYMBOLS["STATUS_CODE_ERROR"] == ("status_code", 2)
    assert ENUM_SYMBOLS["SEVERITY_NUMBER_WARN4"] == ("severity_number", 16)


def test_infer_context_from_signals():
    loc = Loc(1, 1, 1, 2)
    context, conflicts = infer_context([("log", loc)])
    assert context == "log"
    assert conflicts == []


def test_infer_context_conflict():
    loc = Loc(1, 1, 1, 2)
    context, conflicts = infer_context([("log", loc), ("span", loc)])
    assert context is None
    assert len(conflicts) == 2


def test_field_access_classification():
    target = path_of('set(span.attributes["x"], 1)')
    assert isinstance(target.accessors[0], FieldAccess)
    assert isinstance(target.accessors[1], IndexAccess)
