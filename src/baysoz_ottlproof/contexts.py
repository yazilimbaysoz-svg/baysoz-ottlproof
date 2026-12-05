"""OTTL context schemas, path resolution and enum symbol registries."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Union

from . import types
from .ast import FieldAccess, Loc, Path

SchemaNode = Union[str, dict[str, "SchemaNode"]]

SEVERITY_NAMES = ("TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL")


def _severity_group() -> dict[str, int]:
    group = {"SEVERITY_NUMBER_UNSPECIFIED": 0}
    for index, name in enumerate(SEVERITY_NAMES):
        base = 1 + index * 4
        group[f"SEVERITY_NUMBER_{name}"] = base
        for suffix in (2, 3, 4):
            group[f"SEVERITY_NUMBER_{name}{suffix}"] = base + suffix - 1
    return group


ENUM_GROUPS: dict[str, dict[str, int]] = {
    "span_kind": {
        "SPAN_KIND_UNSPECIFIED": 0,
        "SPAN_KIND_INTERNAL": 1,
        "SPAN_KIND_SERVER": 2,
        "SPAN_KIND_CLIENT": 3,
        "SPAN_KIND_PRODUCER": 4,
        "SPAN_KIND_CONSUMER": 5,
    },
    "status_code": {
        "STATUS_CODE_UNSET": 0,
        "STATUS_CODE_OK": 1,
        "STATUS_CODE_ERROR": 2,
    },
    "severity_number": _severity_group(),
}

ENUM_SYMBOLS: dict[str, tuple[str, int]] = {}
for _group_name, _symbols in ENUM_GROUPS.items():
    for _symbol, _number in _symbols.items():
        ENUM_SYMBOLS[_symbol] = (_group_name, _number)

ENUM_FIELDS: dict[tuple[str, ...], str] = {
    ("span", "kind"): "span_kind",
    ("span", "status", "code"): "status_code",
    ("log", "severity_number"): "severity_number",
}

READ_ONLY: frozenset[tuple[str, ...]] = frozenset(
    {
        ("metric", "type"),
        ("metric", "aggregation_temporality"),
        ("metric", "is_monotonic"),
    }
)

_RESOURCE: dict[str, SchemaNode] = {
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
    "schema_url": types.STRING,
}

_SCOPE: dict[str, SchemaNode] = {
    "name": types.STRING,
    "version": types.STRING,
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
    "schema_url": types.STRING,
}

_SPAN: dict[str, SchemaNode] = {
    "name": types.STRING,
    "kind": types.INT,
    "trace_id": types.BYTES,
    "span_id": types.BYTES,
    "parent_span_id": types.BYTES,
    "trace_state": types.STRING,
    "start_time_unix_nano": types.INT,
    "end_time_unix_nano": types.INT,
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
    "flags": types.INT,
    "events": types.SLICE,
    "links": types.SLICE,
    "status": {"code": types.INT, "message": types.STRING},
}

_SPAN_EVENT: dict[str, SchemaNode] = {
    "name": types.STRING,
    "time_unix_nano": types.INT,
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
}

_LOG: dict[str, SchemaNode] = {
    "body": types.ANY,
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
    "flags": types.INT,
    "severity_number": types.INT,
    "severity_text": types.STRING,
    "observed_time_unix_nano": types.INT,
    "time_unix_nano": types.INT,
    "trace_id": types.BYTES,
    "span_id": types.BYTES,
    "event_name": types.STRING,
}

_METRIC: dict[str, SchemaNode] = {
    "name": types.STRING,
    "description": types.STRING,
    "unit": types.STRING,
    "type": types.STRING,
    "aggregation_temporality": types.INT,
    "is_monotonic": types.BOOL,
    "data": types.ANY,
    "metadata": types.MAP,
}

_DATAPOINT: dict[str, SchemaNode] = {
    "attributes": types.MAP,
    "start_time_unix_nano": types.INT,
    "time_unix_nano": types.INT,
    "value_int": types.INT,
    "value_double": types.DOUBLE,
    "count": types.INT,
    "sum": types.DOUBLE,
    "bucket_counts": types.SLICE,
    "explicit_bounds": types.SLICE,
    "scale": types.INT,
    "zero_count": types.INT,
    "flags": types.INT,
    "positive": types.ANY,
    "negative": types.ANY,
}

_PROFILE: dict[str, SchemaNode] = {
    "profile_id": types.BYTES,
    "start_time_unix_nano": types.INT,
    "duration_nano": types.INT,
    "attributes": types.MAP,
    "dropped_attributes_count": types.INT,
    "sample_type": types.STRING,
    "original_payload_format": types.STRING,
}

PRIMARY_FIELDS: dict[str, dict[str, SchemaNode]] = {
    "resource": _RESOURCE,
    "scope": _SCOPE,
    "span": _SPAN,
    "spanevent": _SPAN_EVENT,
    "log": _LOG,
    "metric": _METRIC,
    "datapoint": _DATAPOINT,
    "profile": _PROFILE,
}

CONTEXTS: tuple[str, ...] = tuple(PRIMARY_FIELDS)

SIGNAL_CONTEXTS = frozenset({"span", "spanevent", "log", "metric", "datapoint", "profile"})

# Unqualified path roots that unambiguously identify a signal context.  Used
# only by ``--context auto`` to disambiguate relative telemetry paths.
RELATIVE_HINTS: dict[str, str] = {
    "kind": "span",
    "trace_state": "span",
    "parent_span_id": "span",
    "status": "span",
    "events": "span",
    "links": "span",
    "body": "log",
    "severity_number": "log",
    "severity_text": "log",
    "observed_time_unix_nano": "log",
    "event_name": "log",
    "type": "metric",
    "aggregation_temporality": "metric",
    "is_monotonic": "metric",
    "metadata": "metric",
    "unit": "metric",
    "description": "metric",
    "value_int": "datapoint",
    "value_double": "datapoint",
    "count": "datapoint",
    "sum": "datapoint",
    "bucket_counts": "datapoint",
    "explicit_bounds": "datapoint",
    "scale": "datapoint",
    "zero_count": "datapoint",
    "positive": "datapoint",
    "negative": "datapoint",
    "profile_id": "profile",
    "duration_nano": "profile",
    "sample_type": "profile",
    "original_payload_format": "profile",
}

AUX_ROOTS: dict[str, frozenset[str]] = {
    "resource": frozenset(),
    "scope": frozenset({"resource"}),
    "span": frozenset({"resource", "scope"}),
    "spanevent": frozenset({"span", "resource", "scope"}),
    "log": frozenset({"resource", "scope"}),
    "metric": frozenset({"resource", "scope"}),
    "datapoint": frozenset({"metric", "resource", "scope"}),
    "profile": frozenset({"resource", "scope"}),
}


class PathError(Exception):
    """Raised when an OTTL path cannot be resolved in a context."""

    def __init__(self, message: str, loc: Loc) -> None:
        super().__init__(message)
        self.message = message
        self.loc = loc


@dataclass(frozen=True)
class Resolved:
    type: str
    identity: tuple[str, ...]
    enum_group: str | None = None
    read_only: bool = False


def _is_object(value: SchemaNode) -> bool:
    return isinstance(value, dict)


def resolve(path: Path, context: str) -> Resolved:
    """Resolve an OTTL path against the schema of ``context``."""
    if context not in PRIMARY_FIELDS:
        raise PathError(f"unknown context {context!r}", path.loc)

    root = path.root
    accessors = path.accessors

    if root == "cache":
        return Resolved(types.ANY, ("cache",))

    identity: list[str]
    if root == context:
        identity = [context]
        current: SchemaNode = PRIMARY_FIELDS[context]
    elif root in AUX_ROOTS.get(context, frozenset()):
        identity = [root]
        current = PRIMARY_FIELDS[root]
    elif root in PRIMARY_FIELDS[context]:
        identity = [context, root]
        current = PRIMARY_FIELDS[context][root]
    elif root in PRIMARY_FIELDS:
        raise PathError(
            f"path root {root!r} is a {root} context and cannot be used from the "
            f"{context} context",
            path.loc,
        )
    else:
        available = ", ".join(sorted(PRIMARY_FIELDS[context]))
        raise PathError(
            f"unknown path root {root!r} for the {context} context "
            f"(available roots: {available})",
            path.loc,
        )

    for accessor in accessors:
        if isinstance(accessor, FieldAccess):
            if current == types.ANY:
                identity.append(accessor.name)
                continue
            if not _is_object(current):
                raise PathError(
                    f"field {accessor.name!r} cannot be accessed on a "
                    f"{types.label(str(current))} value",
                    accessor.loc,
                )
            if accessor.name not in current:
                available = ", ".join(sorted(current))
                raise PathError(
                    f"unknown field {accessor.name!r} (available: {available})",
                    accessor.loc,
                )
            current = current[accessor.name]
            identity.append(accessor.name)
            continue

        if _is_object(current):
            raise PathError("object values are not indexable", accessor.loc)
        if current in (types.MAP, types.SLICE, types.ANY):
            current = types.ANY
            identity.append("[]")
            continue
        raise PathError(
            f"{types.label(str(current))} values are not indexable",
            accessor.loc,
        )

    identity_tuple = tuple(identity)
    resolved_type = types.ANY if current == types.ANY else (
        types.MAP if _is_object(current) else str(current)
    )
    return Resolved(
        type=resolved_type,
        identity=identity_tuple,
        enum_group=ENUM_FIELDS.get(identity_tuple),
        read_only=identity_tuple in READ_ONLY,
    )


def infer_context(statement_paths: list[tuple[str, Loc]]) -> tuple[str | None, list[Loc]]:
    """Infer a single signal context from path roots.

    Returns ``(context, conflicting_locations)``.  ``context`` is ``None`` when
    no signal root was observed.
    """
    roots = [(root, loc) for root, loc in statement_paths if root in SIGNAL_CONTEXTS]
    distinct = {root for root, _ in roots}
    if len(distinct) <= 1:
        return (roots[0][0] if roots else None), []
    first_loc = roots[0][1]
    conflicts = [loc for _, loc in roots[1:]]
    return None, [first_loc, *conflicts]
