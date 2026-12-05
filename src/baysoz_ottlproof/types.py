"""OTTL value-type lattice and assignability rules.

The type names follow the OTTL / Go value model.  The analyzer is deliberately
conservative: unknown or dynamic values are represented by ``ANY`` and are
accepted everywhere, which keeps the oracle free of speculative findings.
"""

from __future__ import annotations

ANY = "any"
NIL = "nil"
STRING = "string"
INT = "int"
DOUBLE = "double"
BOOL = "bool"
BYTES = "bytes"
TIME = "time"
DURATION = "duration"
MAP = "map"
SLICE = "slice"
NONE = "none"

NUMERIC = frozenset({INT, DOUBLE})
ORDERABLE = frozenset({INT, DOUBLE, STRING, BYTES, TIME, DURATION, BOOL})
CONCRETE = frozenset({STRING, INT, DOUBLE, BOOL, BYTES, TIME, DURATION, MAP, SLICE, NIL})

# Types that may be indexed with ``[...]`` and their element type.
INDEXABLE = {MAP: ANY, SLICE: ANY, ANY: ANY}

TYPE_LABELS = {
    STRING: "string",
    INT: "int64",
    DOUBLE: "float64",
    BOOL: "bool",
    BYTES: "bytes",
    TIME: "time.Time",
    DURATION: "time.Duration",
    MAP: "pcommon.Map",
    SLICE: "pcommon.Slice",
    ANY: "dynamic value",
    NIL: "nil",
    NONE: "no value",
}


def label(type_name: str) -> str:
    """Return a human readable label for a type."""
    return TYPE_LABELS.get(type_name, type_name)


def is_numeric(type_name: str) -> bool:
    return type_name in NUMERIC


def is_dynamic(type_name: str) -> bool:
    return type_name in (ANY, NIL)


def assignable(actual: str, expected: str) -> bool:
    """Return whether ``actual`` can be passed where ``expected`` is required."""
    if expected in (ANY,):
        return True
    if actual == ANY:
        return True
    if actual == expected:
        return True
    # Enums are int64 in the OTTL grammar.
    if expected == INT and actual == INT:
        return True
    # A nil value is a legal Getter/Setter argument in OTTL.
    if actual == NIL:
        return expected in (ANY, MAP, SLICE, BYTES, STRING, TIME, DURATION)
    # Numeric widening is accepted for getters; math mixing is checked
    # separately with the dedicated invalid-math rule.
    if expected == DOUBLE and actual == INT:
        return True
    return False


def result_type(left: str, right: str) -> str:
    """Return the unified type of two compatible operands, or ``ANY``."""
    if left == ANY or right == ANY:
        return ANY
    if left == right:
        return left
    if left in NUMERIC and right in NUMERIC:
        return DOUBLE
    return ANY
