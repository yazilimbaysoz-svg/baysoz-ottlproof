from baysoz_ottlproof.analyzer import analyze_text
from baysoz_ottlproof.registry import FUNCTIONS, lookup


def rules(text: str, context: str = "auto") -> set[str]:
    return {diag.rule for diag in analyze_text(text, context=context).diagnostics}


def test_registry_lookup():
    assert lookup("set") is not None
    assert lookup("IsMatch") is not None
    assert lookup("nope") is None
    assert FUNCTIONS["IsRootSpan"].contexts == frozenset({"span", "spanevent"})


def test_arity_missing():
    assert "OTTL002" in rules('set(log.body, Int())')


def test_arity_too_many():
    assert "OTTL002" in rules('set(log.body, Int(1, 2))')


def test_unknown_named_argument():
    assert "OTTL003" in rules('set(log.body, Int(target=1, nope=2))')


def test_duplicate_named_argument():
    assert "OTTL003" in rules('set(log.body, Int(target=1, target=2))')


def test_positional_after_named():
    assert "OTTL003" in rules('set(log.body, Int(target=1, 2))')


def test_argument_type_mismatch():
    assert "OTTL004" in rules('set(log.body, Split(1, ","))')


def test_list_element_type_mismatch():
    assert "OTTL004" in rules("keep_keys(log.attributes, [1, 2, 3])")


def test_invalid_regex():
    assert "OTTL009" in rules('set(log.body, IsMatch(log.attributes["x"], "("))')


def test_re2_incompatible_regex():
    assert "OTTL019" in rules(
        'set(log.body, IsMatch(log.attributes["x"], "(?=admin)"))'
    )


def test_valid_re2_regex_is_clean():
    assert rules('set(log.body, IsMatch(log.attributes["x"], "\\\\d+"))') == set()


def test_invalid_string_enum_value():
    assert "OTTL018" in rules('merge_maps(log.attributes, resource.attributes, "bogus")')


def test_context_restriction():
    assert "OTTL015" in rules("set(log.body, IsRootSpan())")


def test_read_only_target():
    assert "OTTL007" in rules('set(metric.type, "sum")')


def test_target_must_be_path():
    assert "OTTL005" in rules('delete_key("not-a-path", "key")')
    assert "OTTL005" in rules('set("not-a-path", "value")')


def test_time_math_multiplication():
    assert "OTTL010" in rules("set(log.attributes[\"t\"], Now() * 2)")


def test_divide_by_zero():
    assert "OTTL011" in rules('set(log.attributes["x"], 10 / 0)')


def test_ordering_maps_rejected():
    assert "OTTL012" in rules(
        'set(log.attributes["x"], resource.attributes < resource.attributes)'
    )


def test_boolean_operand_must_be_bool():
    assert "OTTL012" in rules('set(log.attributes["x"], 1) where 1 and true')


def test_enum_field_rejects_string():
    assert "OTTL008" in rules('set(log.severity_number, "INFO")')


def test_enum_group_mismatch():
    assert "OTTL008" in rules("set(span.kind, STATUS_CODE_ERROR)", context="span")


def test_unknown_enum_symbol():
    assert "OTTL008" in rules("set(log.severity_number, SEVERITY_NUMBER_NOPE)")


def test_enum_comparison_with_string():
    assert "OTTL008" in rules(
        'set(log.attributes["x"], 1) where log.severity_number == "INFO"'
    )


def test_numeric_ordering_is_clean():
    assert (
        rules(
            'set(log.attributes["x"], 1) where log.severity_number > 5'
        )
        == set()
    )
