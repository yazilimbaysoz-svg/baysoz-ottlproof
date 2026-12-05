"""OTTL function signature registry used by the conformance analyzer.

The registry covers the standard ``ottlfuncs`` editors and converters that are
relevant to production pipelines.  Parameters that OTTL models as dynamic
getters are intentionally typed as ``any`` so that the oracle never guesses.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import types

__all__ = ["FUNCTIONS", "FuncSpec", "Param", "lookup"]


@dataclass(frozen=True)
class Param:
    name: str
    type: str = types.ANY
    optional: bool = False
    list_elem: str | None = None
    setter: bool = False
    regex: bool = False
    enum_values: frozenset[str] | None = None


@dataclass(frozen=True)
class FuncSpec:
    name: str
    converter: bool
    params: tuple[Param, ...]
    returns: str = types.ANY
    contexts: frozenset[str] | None = None
    experimental: bool = False


def _p(
    name: str,
    type_name: str = types.ANY,
    *,
    optional: bool = False,
    list_elem: str | None = None,
    setter: bool = False,
    regex: bool = False,
    enum_values: frozenset[str] | None = None,
) -> Param:
    return Param(
        name=name,
        type=type_name,
        optional=optional,
        list_elem=list_elem,
        setter=setter,
        regex=regex,
        enum_values=enum_values,
    )


def _editor(name: str, params: tuple[Param, ...], returns: str = types.NONE, **kw) -> FuncSpec:
    return FuncSpec(name=name, converter=False, params=params, returns=returns, **kw)


def _converter(
    name: str,
    params: tuple[Param, ...],
    returns: str,
    *,
    contexts: frozenset[str] | None = None,
) -> FuncSpec:
    return FuncSpec(
        name=name,
        converter=True,
        params=params,
        returns=returns,
        contexts=contexts,
    )


_REPLACE_STRATEGY = frozenset({"insert", "update", "upsert"})
_CASE_VALUES = frozenset({"lower", "upper", "snake", "camel"})
_SORT_ORDER = frozenset({"asc", "desc"})

_SPECS: list[FuncSpec] = [
    # ---------------------------------------------------------------- editors
    _editor("set", (_p("target", setter=True), _p("value")), returns=types.ANY),
    _editor("clear", (_p("target", setter=True),)),
    _editor("delete_key", (_p("target", types.MAP, setter=True), _p("key", types.STRING))),
    _editor(
        "delete_matching_keys",
        (
            _p("target", types.MAP, setter=True),
            _p("pattern", types.STRING, regex=True),
        ),
    ),
    _editor(
        "keep_matching_keys",
        (
            _p("target", types.MAP, setter=True),
            _p("pattern", types.STRING, regex=True),
        ),
    ),
    _editor(
        "keep_keys",
        (
            _p("target", types.MAP, setter=True),
            _p("keys", types.SLICE, list_elem=types.STRING),
        ),
    ),
    _editor(
        "delete_index",
        (
            _p("target", types.SLICE, setter=True),
            _p("startIndex", types.INT),
            _p("endIndex", types.INT, optional=True),
        ),
    ),
    _editor(
        "truncate_all",
        (
            _p("target", types.MAP, setter=True),
            _p("limit", types.INT),
            _p("utf8_safe", types.BOOL, optional=True),
            _p("truncation_marker", types.STRING, optional=True),
        ),
    ),
    _editor("stringify_all", (_p("target", types.MAP, setter=True),)),
    _editor(
        "flatten",
        (
            _p("target", types.MAP, setter=True),
            _p("prefix", types.STRING, optional=True),
            _p("depth", types.INT, optional=True),
            _p("resolveConflicts", types.BOOL, optional=True),
        ),
    ),
    _editor(
        "merge_maps",
        (
            _p("target", types.MAP, setter=True),
            _p("source", types.MAP),
            _p("strategy", types.STRING, enum_values=_REPLACE_STRATEGY),
        ),
    ),
    _editor(
        "replace_all_matches",
        (
            _p("target", types.MAP, setter=True),
            _p("pattern", types.STRING, regex=True),
            _p("replacement", types.STRING),
            _p("function", types.STRING, optional=True),
            _p("replacementFormat", types.STRING, optional=True),
        ),
    ),
    _editor(
        "replace_all_patterns",
        (
            _p("target", types.MAP, setter=True),
            _p("mode", types.STRING, optional=True),
            _p("regex_pattern", types.STRING, regex=True),
            _p("replacement", types.STRING),
            _p("function", types.STRING, optional=True),
            _p("replacementFormat", types.STRING, optional=True),
        ),
    ),
    _editor(
        "replace_match",
        (
            _p("target", types.STRING, setter=True),
            _p("pattern", types.STRING, regex=True),
            _p("replacement", types.STRING),
            _p("function", types.STRING, optional=True),
            _p("replacementFormat", types.STRING, optional=True),
        ),
    ),
    _editor(
        "replace_pattern",
        (
            _p("target", types.STRING, setter=True),
            _p("regex_pattern", types.STRING, regex=True),
            _p("replacement", types.STRING),
            _p("function", types.STRING, optional=True),
            _p("replacementFormat", types.STRING, optional=True),
        ),
    ),
    _editor(
        "limit",
        (
            _p("target", types.MAP, setter=True),
            _p("limit", types.INT),
            _p("priority_keys", types.SLICE, list_elem=types.STRING),
        ),
    ),
    _editor(
        "append",
        (
            _p("target", setter=True),
            _p("value", optional=True),
            _p("values", optional=True),
        ),
    ),
    # -------------------------------------------------------------- converters
    _converter("Int", (_p("target"),), types.INT),
    _converter("Double", (_p("target"),), types.DOUBLE),
    _converter("String", (_p("target"),), types.STRING),
    _converter("Bool", (_p("target"),), types.BOOL),
    _converter("Duration", (_p("duration"),), types.DURATION),
    _converter(
        "Time",
        (
            _p("time"),
            _p("format", types.STRING),
            _p("location", types.STRING, optional=True),
            _p("locale", types.STRING, optional=True),
        ),
        types.TIME,
    ),
    _converter("FormatTime", (_p("time"), _p("format", types.STRING)), types.STRING),
    _converter("Now", (), types.TIME),
    _converter(
        "Unix",
        (_p("seconds", types.INT), _p("nanoseconds", types.INT, optional=True)),
        types.TIME,
    ),
    _converter("UnixSeconds", (_p("time"),), types.INT),
    _converter("UnixMilli", (_p("time"),), types.INT),
    _converter("UnixMicro", (_p("time"),), types.INT),
    _converter("UnixNano", (_p("time"),), types.INT),
    _converter("TruncateTime", (_p("time"), _p("duration")), types.TIME),
    _converter("Hours", (_p("duration"),), types.DOUBLE),
    _converter("Minutes", (_p("duration"),), types.INT),
    _converter("Seconds", (_p("duration"),), types.INT),
    _converter("Milliseconds", (_p("duration"),), types.INT),
    _converter("Microseconds", (_p("duration"),), types.INT),
    _converter("Nanoseconds", (_p("duration"),), types.INT),
    _converter("Day", (_p("time"),), types.INT),
    _converter("Hour", (_p("time"),), types.INT),
    _converter("Minute", (_p("time"),), types.INT),
    _converter("Month", (_p("time"),), types.INT),
    _converter("Second", (_p("time"),), types.INT),
    _converter("Nanosecond", (_p("time"),), types.INT),
    _converter("Weekday", (_p("time"),), types.INT),
    _converter("Year", (_p("time"),), types.INT),
    _converter(
        "Concat",
        (_p("vals", types.SLICE, list_elem=types.ANY), _p("delimiter", types.STRING)),
        types.STRING,
    ),
    _converter("Split", (_p("target", types.STRING), _p("delimiter", types.STRING)), types.SLICE),
    _converter(
        "Substring",
        (
            _p("target", types.STRING),
            _p("start", types.INT),
            _p("length", types.INT),
            _p("utf8_safe", types.BOOL, optional=True),
        ),
        types.STRING,
    ),
    _converter(
        "Trim",
        (_p("target", types.STRING), _p("replacement", types.STRING, optional=True)),
        types.STRING,
    ),
    _converter(
        "TrimPrefix",
        (_p("target", types.STRING), _p("prefix", types.STRING)),
        types.STRING,
    ),
    _converter(
        "TrimSuffix",
        (_p("target", types.STRING), _p("suffix", types.STRING)),
        types.STRING,
    ),
    _converter("ToUpperCase", (_p("target"),), types.STRING),
    _converter("ToLowerCase", (_p("target"),), types.STRING),
    _converter("ToCamelCase", (_p("target"),), types.STRING),
    _converter("ToSnakeCase", (_p("target"),), types.STRING),
    _converter(
        "ConvertCase",
        (_p("target", types.STRING), _p("toCase", types.STRING, enum_values=_CASE_VALUES)),
        types.STRING,
    ),
    _converter("HasPrefix", (_p("target", types.STRING), _p("prefix", types.STRING)), types.BOOL),
    _converter("HasSuffix", (_p("target", types.STRING), _p("suffix", types.STRING)), types.BOOL),
    _converter("IsMatch", (_p("target"), _p("pattern", types.STRING, regex=True)), types.BOOL),
    _converter("IsString", (_p("target"),), types.BOOL),
    _converter("IsInt", (_p("target"),), types.BOOL),
    _converter("IsDouble", (_p("target"),), types.BOOL),
    _converter("IsBool", (_p("target"),), types.BOOL),
    _converter("IsMap", (_p("target"),), types.BOOL),
    _converter("IsList", (_p("target"),), types.BOOL),
    _converter("IsEmpty", (_p("target"),), types.BOOL),
    _converter("IsValidLuhn", (_p("target"),), types.BOOL),
    _converter(
        "IsInCIDR",
        (
            _p("target"),
            _p("networks", types.SLICE, list_elem=types.STRING),
        ),
        types.BOOL,
    ),
    _converter("IsRootSpan", (), types.BOOL, contexts=frozenset({"span", "spanevent"})),
    _converter("Len", (_p("target"),), types.INT),
    _converter("Keys", (_p("target", types.MAP),), types.SLICE),
    _converter("Values", (_p("target", types.MAP),), types.SLICE),
    _converter("Index", (_p("target"), _p("value")), types.INT),
    _converter("ContainsValue", (_p("target"), _p("item")), types.BOOL),
    _converter(
        "Sort",
        (
            _p("target", types.SLICE),
            _p("order", types.STRING, optional=True, enum_values=_SORT_ORDER),
        ),
        types.SLICE,
    ),
    _converter("ParseInt", (_p("target"), _p("base", types.INT)), types.INT),
    _converter("ParseJSON", (_p("target"), _p("parse_ints", types.BOOL, optional=True)), types.ANY),
    _converter(
        "ParseCSV",
        (
            _p("target", types.STRING),
            _p("header", types.STRING),
            _p("delimiter", types.STRING, optional=True),
            _p("headerDelimiter", types.STRING, optional=True),
            _p("mode", types.STRING, optional=True),
        ),
        types.SLICE,
    ),
    _converter(
        "ParseKeyValue",
        (
            _p("target", types.STRING),
            _p("delimiter", types.STRING, optional=True),
            _p("pair_delimiter", types.STRING, optional=True),
        ),
        types.MAP,
    ),
    _converter("ParseSeverity", (_p("target"), _p("mapping")), types.INT),
    _converter(
        "Base64Encode",
        (_p("target"), _p("variant", types.STRING, optional=True)),
        types.STRING,
    ),
    _converter("Decode", (_p("target", types.STRING), _p("encoding", types.STRING)), types.STRING),
    _converter("Hex", (_p("target"),), types.STRING),
    _converter("MD5", (_p("target"),), types.STRING),
    _converter("SHA1", (_p("target"),), types.STRING),
    _converter("SHA256", (_p("target"),), types.STRING),
    _converter("SHA512", (_p("target"),), types.STRING),
    _converter("FNV", (_p("target"),), types.STRING),
    _converter("XXH3", (_p("target"),), types.STRING),
    _converter("XXH128", (_p("target"),), types.STRING),
    _converter("Murmur3Hash", (_p("target"),), types.STRING),
    _converter("Murmur3Hash128", (_p("target"),), types.STRING),
    _converter("UUID", (), types.STRING),
    _converter("UUIDv7", (), types.STRING),
    _converter("SpanID", (_p("target"),), types.BYTES),
    _converter("TraceID", (_p("target"),), types.BYTES),
    _converter("Coalesce", (_p("values", types.SLICE, list_elem=types.ANY),), types.ANY),
    _converter(
        "SliceToMap",
        (
            _p("target", types.SLICE),
            _p("keyPath", optional=True),
            _p("valuePath", optional=True),
        ),
        types.MAP,
    ),
    _converter(
        "ExtractPatterns",
        (_p("target", types.STRING), _p("pattern", types.STRING, regex=True)),
        types.MAP,
    ),
    _converter(
        "Format",
        (_p("format", types.STRING), _p("vals", types.SLICE, list_elem=types.ANY)),
        types.STRING,
    ),
    _converter("UserAgent", (_p("user_agent", types.STRING),), types.MAP),
    _converter("URL", (_p("u_r_i", types.STRING),), types.MAP),
    _converter("Log", (_p("target"),), types.DOUBLE),
]

FUNCTIONS: dict[str, FuncSpec] = {spec.name: spec for spec in _SPECS}


def lookup(name: str) -> FuncSpec | None:
    return FUNCTIONS.get(name)
