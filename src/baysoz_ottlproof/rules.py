"""Rule catalogue for baysoz-ottlproof."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"note": 0, "warning": 1, "error": 2}


@dataclass(frozen=True)
class Rule:
    code: str
    slug: str
    title: str
    description: str
    help: str
    severity: str = "error"
    tags: tuple[str, ...] = ("ottl", "opentelemetry")


RULES: dict[str, Rule] = {
    "OTTL001": Rule(
        "OTTL001",
        "unknown-function",
        "Unknown OTTL function",
        "The function is not part of the standard ottlfuncs registry known to this release.",
        "Check the function name and case: editors start lowercase, converters uppercase.",
    ),
    "OTTL002": Rule(
        "OTTL002",
        "arity-mismatch",
        "Wrong number of function arguments",
        "The invocation does not supply the required arguments or supplies too many.",
        "Match the documented OTTL signature; optional arguments follow required ones.",
    ),
    "OTTL003": Rule(
        "OTTL003",
        "argument-error",
        "Invalid function argument list",
        "A named argument is unknown, duplicated, or placed before a positional argument.",
        "Use documented snake_case argument names and place named arguments after positional ones.",
    ),
    "OTTL004": Rule(
        "OTTL004",
        "type-mismatch",
        "Argument or assignment type mismatch",
        "A value of the wrong OTTL type is passed to a function or assigned to a field.",
        "Convert with Int(), Double(), String(), or use a value of the expected type.",
    ),
    "OTTL005": Rule(
        "OTTL005",
        "target-not-writable",
        "Editor target is not writable",
        "An editor that mutates telemetry received a literal or computed value instead of a path.",
        "Pass a writable OTTL path such as attributes[\"key\"] as the editor target.",
    ),
    "OTTL006": Rule(
        "OTTL006",
        "unknown-path",
        "Path is not valid in the selected context",
        "The path root or field does not exist in the OTel context schema, or is not reachable.",
        "Use a documented path for the active context (log, span, metric, datapoint, ...).",
    ),
    "OTTL007": Rule(
        "OTTL007",
        "read-only-target",
        "Path is read-only",
        "The analyzer models the field as immutable for the active context.",
        "Write to a mutable field such as attributes or a documented setter path instead.",
    ),
    "OTTL008": Rule(
        "OTTL008",
        "invalid-enum",
        "Invalid enum symbol for field",
        "An enum symbol is unknown or does not belong to the enum group of the target field.",
        "Use a documented symbol, for example STATUS_CODE_ERROR or SPAN_KIND_SERVER.",
    ),
    "OTTL009": Rule(
        "OTTL009",
        "invalid-regex",
        "Invalid regular expression",
        "A literal regular expression argument does not compile.",
        "Fix the expression to a valid RE2-compatible regular expression.",
    ),
    "OTTL010": Rule(
        "OTTL010",
        "invalid-math",
        "Invalid math expression",
        "Math operands are not numeric, mix int64/float64, or use unsupported time ops.",
        "Convert operands to a common numeric type, or restrict time values to + and -.",
    ),
    "OTTL011": Rule(
        "OTTL011",
        "divide-by-zero",
        "Literal division by zero",
        "A math expression divides a literal by a literal zero.",
        "Guard the divisor or remove the expression.",
    ),
    "OTTL012": Rule(
        "OTTL012",
        "invalid-operand",
        "Invalid operand for operator",
        "A comparison or boolean operator received operands that cannot support it.",
        "Compare values of orderable types and use and/or/not only with boolean expressions.",
    ),
    "OTTL013": Rule(
        "OTTL013",
        "condition-not-boolean",
        "Where clause is not boolean",
        "The where expression does not evaluate to a boolean value.",
        "Use a comparison such as attributes[\"x\"] != nil or a boolean converter.",
    ),
    "OTTL014": Rule(
        "OTTL014",
        "hardcoded-secret",
        "Hard-coded credential in OTTL source",
        "A string literal matches a known credential shape shipped in collector config.",
        "Load secrets from the environment or a secret manager; never commit them to config.",
    ),
    "OTTL015": Rule(
        "OTTL015",
        "context-restriction",
        "Function not available in this context",
        "The function is only valid for a subset of OTel signal contexts.",
        "Move the statement to a processor operating on the documented context.",
    ),
    "OTTL016": Rule(
        "OTTL016",
        "context-conflict",
        "Multiple signal contexts in one statement",
        "A single OTTL statement references paths from more than one signal context.",
        "Split the statement into per-signal processor pipelines.",
    ),
    "OTTL017": Rule(
        "OTTL017",
        "constant-condition",
        "Constant where clause",
        "A literal boolean condition makes the editor always or never execute.",
        "Remove the dead machine-generated guard or replace it with a real condition.",
        severity="warning",
    ),
    "OTTL018": Rule(
        "OTTL018",
        "invalid-enum-value",
        "Invalid string enum argument",
        "A literal argument is not one of the documented values for that function parameter.",
        "Use the documented lowercase literal value.",
    ),
    "OTTL019": Rule(
        "OTTL019",
        "re2-incompatible-regex",
        "Regex uses RE2-incompatible syntax",
        "The Go regexp engine used by OTTL rejects lookaround, backreferences, and atomic groups.",
        "Rewrite the expression using RE2 constructs or pre-filter with a converter.",
    ),
    "OTTL020": Rule(
        "OTTL020",
        "duplicate-target",
        "Field assigned more than once",
        "Two set statements in the same source write different values to the same target.",
        "Remove the redundant assignment or make the intent explicit with a single set.",
        severity="warning",
    ),
    "OTTL021": Rule(
        "OTTL021",
        "syntax-error",
        "OTTL syntax error",
        "The statement cannot be parsed by the OTTL grammar.",
        "Fix the reported token; see the OTTL language reference for the grammar.",
    ),
}
