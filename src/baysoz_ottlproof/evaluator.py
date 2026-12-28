# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic OTLP-shaped record model and OTTL statement evaluator.

Attribution: Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
import hashlib
import json
from typing import Any

from .ast_nodes import (
    BinaryExpr,
    CallExpr,
    Expr,
    ListExpr,
    Literal,
    MapExpr,
    PathExpr,
    Statement,
    UnaryExpr,
    format_path,
)
from .errors import MAX_ITERATIONS, MAX_STRING_LENGTH, OttlError

ERROR_MODES = frozenset({"ignore", "silent", "propagate"})
ROOTS = frozenset(
    {
        "resource",
        "attributes",
        "body",
        "log",
        "span",
        "metric",
        "datapoint",
        "cache",
        "severity_text",
        "severity_number",
        "span_name",
        "trace_id",
        "span_id",
        "links",
    }
)


class PathMissing(OttlError):
    """Raised when a path cannot be resolved on the current telemetry record."""


@dataclass
class TelemetryRecord:
    witness_id: str
    signal: str
    resource: dict[str, Any] = field(default_factory=dict)
    attributes: dict[str, Any] = field(default_factory=dict)
    body: Any = None
    severity_text: str = ""
    severity_number: int = 0
    span_name: str = ""
    trace_id: str = ""
    span_id: str = ""
    links: list[dict[str, Any]] = field(default_factory=list)
    cache: dict[str, Any] = field(default_factory=dict)

    def clone(self) -> TelemetryRecord:
        return deepcopy(self)

    def canonical_json(self) -> str:
        payload = {
            "witness_id": self.witness_id,
            "signal": self.signal,
            "resource": self.resource,
            "attributes": self.attributes,
            "body": self.body,
            "severity_text": self.severity_text,
            "severity_number": self.severity_number,
            "span_name": self.span_name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "links": self.links,
        }
        return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    def digest(self) -> str:
        return hashlib.sha256(self.canonical_json().encode("utf-8")).hexdigest()


@dataclass
class StatementResult:
    source: str
    status: str
    error_code: str | None = None
    error_message: str | None = None
    line: int = 1
    col: int = 1
    paths_written: tuple[str, ...] = ()


class EvalContext:
    """Path resolution and mutation helpers for a single record evaluation."""

    def __init__(self, record: TelemetryRecord, context_name: str) -> None:
        self.record = record
        self.context_name = context_name
        self.paths_read: set[str] = set()
        self.paths_written: set[str] = set()

    def _root_container(self, root: str, path: PathExpr) -> Any:
        if root not in ROOTS:
            raise OttlError(
                "OTTL-CONTEXT",
                f"unknown OTTL path root '{root}'",
                path.span.line,
                path.span.col,
            )
        allowed = _allowed_roots(self.context_name)
        if root not in allowed:
            raise OttlError(
                "OTTL-CONTEXT",
                f"path root '{root}' is invalid in '{self.context_name}' context",
                path.span.line,
                path.span.col,
            )
        record = self.record
        mapping: dict[str, Any] = {
            "resource": record.resource,
            "attributes": record.attributes,
            "body": record.body,
            "log": {
                "resource": record.resource,
                "attributes": record.attributes,
                "body": record.body,
                "severity_text": record.severity_text,
                "severity_number": record.severity_number,
                "cache": record.cache,
                "links": record.links,
            },
            "span": {
                "attributes": record.attributes,
                "name": record.span_name,
                "trace_id": record.trace_id,
                "span_id": record.span_id,
                "links": record.links,
                "cache": record.cache,
            },
            "metric": {"name": record.span_name, "attributes": record.attributes},
            "datapoint": {"attributes": record.attributes},
            "cache": record.cache,
            "links": record.links,
            "severity_text": record.severity_text,
            "severity_number": record.severity_number,
            "span_name": record.span_name,
            "trace_id": record.trace_id,
            "span_id": record.span_id,
        }
        return mapping[root]

    def resolve(self, path: PathExpr) -> Any:
        segments = list(path.segments)
        if path.root == "resource" and segments[:1] == ["attributes"]:
            segments = segments[1:]
        if path.root == "span" and segments[:1] == ["attributes"]:
            segments = segments[1:]
        current = self._root_container(path.root, path)
        self.paths_read.add(format_path(path))
        for segment in segments:
            if isinstance(current, dict) and isinstance(segment, str):
                if segment not in current:
                    raise PathMissing(
                        "OTTL-PATH", f"path segment '{segment}' not found", path.span.line, path.span.col
                    )
                current = current[segment]
            elif isinstance(current, list) and isinstance(segment, int):
                if segment < 0 or segment >= len(current):
                    raise PathMissing(
                        "OTTL-PATH", f"index {segment} out of range", path.span.line, path.span.col
                    )
                current = current[segment]
            else:
                raise PathMissing(
                    "OTTL-PATH", "cannot traverse non-container value", path.span.line, path.span.col
                )
        return current

    def resolve_target(self, path: PathExpr, create: bool = False) -> tuple[Any, str | int]:
        self._root_container(path.root, path)
        if not path.segments:
            root_fields = {
                "attributes": "attributes",
                "resource": "resource",
                "body": "body",
                "links": "links",
                "severity_text": "severity_text",
                "severity_number": "severity_number",
                "span_name": "span_name",
                "trace_id": "trace_id",
                "span_id": "span_id",
                "cache": "cache",
            }
            field_name = root_fields.get(path.root)
            if field_name is None:
                raise OttlError(
                    "OTTL-PATH",
                    f"root '{path.root}' cannot be assigned directly",
                    path.span.line,
                    path.span.col,
                )
            return self.record, field_name
        parent = self.resolve(PathExpr(path.root, path.segments[:-1], path.span))
        key = path.segments[-1]
        if isinstance(parent, dict) and isinstance(key, str):
            if create or key in parent:
                return parent, key
        elif isinstance(parent, list) and isinstance(key, int):
            if create or 0 <= key < len(parent):
                return parent, key
        else:
            raise OttlError(
                "OTTL-PATH", "editor target is not a mapping or list", path.span.line, path.span.col
            )
        raise OttlError(
            "OTTL-PATH", f"path segment '{key}' not found", path.span.line, path.span.col
        )


def _allowed_roots(context_name: str) -> frozenset[str]:
    if context_name == "log":
        return frozenset(
            {
                "resource",
                "attributes",
                "body",
                "log",
                "cache",
                "links",
                "severity_text",
                "severity_number",
            }
        )
    if context_name == "span":
        return frozenset(
            {"resource", "attributes", "span", "cache", "links", "trace_id", "span_id"}
        )
    if context_name in ("metric", "datapoint"):
        return frozenset({"resource", "attributes", "metric", "datapoint", "cache"})
    if context_name == "resource":
        return frozenset({"resource", "cache"})
    raise OttlError("OTTL-CONTEXT", f"unknown OTTL context '{context_name}'")


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return bool(value)
    if isinstance(value, (list, dict)):
        return bool(value)
    return True


def _compare(op: str, left: Any, right: Any, span_line: int, span_col: int) -> bool:
    if op == "==":
        return left == right
    if op == "!=":
        return left != right
    if op in ("<", "<=", ">", ">="):
        if isinstance(left, bool) or isinstance(right, bool) or left is None or right is None:
            raise OttlError(
                "OTTL-TYPE", f"ordering operator '{op}' requires numeric or string operands", span_line, span_col
            )
        try:
            if op == "<":
                return left < right
            if op == "<=":
                return left <= right
            if op == ">":
                return left > right
            return left >= right
        except TypeError as exc:
            raise OttlError(
                "OTTL-TYPE", f"incompatible operands for '{op}'", span_line, span_col
            ) from exc
    raise OttlError("OTTL-SYNTAX", f"unsupported operator '{op}'", span_line, span_col)


def evaluate_expr(expr: Expr, ctx: EvalContext) -> Any:
    if isinstance(expr, Literal):
        if isinstance(expr.value, str) and len(expr.value) > MAX_STRING_LENGTH:
            raise OttlError("OTTL-COMPLEXITY", "string literal exceeds maximum length")
        return expr.value
    if isinstance(expr, PathExpr):
        return ctx.resolve(expr)
    if isinstance(expr, ListExpr):
        if len(expr.items) > MAX_ITERATIONS:
            raise OttlError("OTTL-COMPLEXITY", "list literal exceeds maximum length")
        return [evaluate_expr(item, ctx) for item in expr.items]
    if isinstance(expr, MapExpr):
        if len(expr.entries) > MAX_ITERATIONS:
            raise OttlError("OTTL-COMPLEXITY", "map literal exceeds maximum length")
        return {key: evaluate_expr(value, ctx) for key, value in expr.entries}
    if isinstance(expr, UnaryExpr):
        if expr.op != "not":
            raise OttlError("OTTL-SYNTAX", f"unknown unary operator '{expr.op}'")
        return not _truthy(evaluate_expr(expr.operand, ctx))
    if isinstance(expr, BinaryExpr):
        if expr.op == "and":
            return _truthy(evaluate_expr(expr.left, ctx)) and _truthy(
                evaluate_expr(expr.right, ctx)
            )
        if expr.op == "or":
            return _truthy(evaluate_expr(expr.left, ctx)) or _truthy(
                evaluate_expr(expr.right, ctx)
            )
        left = evaluate_expr(expr.left, ctx)
        right = evaluate_expr(expr.right, ctx)
        return _compare(expr.op, left, right, expr.span.line, expr.span.col)
    if isinstance(expr, CallExpr):
        from . import functions

        return functions.evaluate_call(expr, ctx)
    raise OttlError("OTTL-SYNTAX", "unexpected expression node")


def evaluate_statement(
    statement: Statement, record: TelemetryRecord, context_name: str, error_mode: str = "ignore"
) -> StatementResult:
    """Evaluate one statement in place on a record under the configured error mode."""
    from . import functions

    if error_mode not in ERROR_MODES:
        raise OttlError("OTTL-CONFIG", f"unsupported error_mode '{error_mode}'")
    ctx = EvalContext(record, context_name)
    try:
        if statement.condition is not None and not _truthy(
            evaluate_expr(statement.condition, ctx)
        ):
            return StatementResult(statement.source, "skipped")
        functions.evaluate_call(statement.expr, ctx)
        return StatementResult(
            statement.source,
            "applied",
            paths_written=tuple(sorted(ctx.paths_written)),
        )
    except OttlError as exc:
        if error_mode == "propagate":
            return StatementResult(
                statement.source,
                "aborted",
                exc.code,
                exc.message,
                exc.line,
                exc.col,
            )
        return StatementResult(
            statement.source,
            "error_swallowed",
            exc.code,
            exc.message,
            exc.line,
            exc.col,
        )
