# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Registry and deterministic implementations of supported OTTL editors and converters.

Attribution: Baysöz Labs <baysozlabs@proton.me>

Unsupported functions are reported as explicit diagnostics rather than silently
ignored, so a CI gate never mistakes an unimplemented statement for a safe no-op.
"""

from __future__ import annotations

from dataclasses import dataclass
from copy import deepcopy
import hashlib
import json
import re
from typing import TYPE_CHECKING, Any

from .ast_nodes import CallExpr, PathExpr, format_path
from .errors import MAX_ITERATIONS, MAX_STRING_LENGTH, OttlError
from .evaluator import TelemetryRecord

if TYPE_CHECKING:
    from .evaluator import EvalContext


@dataclass(frozen=True)
class FunctionSpec:
    name: str
    kind: str
    min_args: int
    max_args: int
    summary: str


def _editor(name: str, min_args: int, max_args: int, summary: str) -> FunctionSpec:
    return FunctionSpec(name, "editor", min_args, max_args, summary)


def _converter(name: str, min_args: int, max_args: int, summary: str) -> FunctionSpec:
    return FunctionSpec(name, "converter", min_args, max_args, summary)


_SPECS: tuple[FunctionSpec, ...] = (
    _editor("set", 2, 2, "Set a path value"),
    _editor("upsert", 2, 2, "Insert or replace a path value"),
    _editor("delete_key", 1, 1, "Delete a single map key"),
    _editor("delete_matching_keys", 2, 2, "Delete map keys matching a regex"),
    _editor("keep_keys", 2, 2, "Retain only enumerated map keys"),
    _editor("replace_pattern", 3, 3, "Replace first regex match in a string"),
    _editor("replace_all_patterns", 3, 3, "Replace regex matches across map values"),
    _editor("truncate_all", 2, 2, "Truncate string values in a map"),
    _editor("limit", 2, 2, "Keep at most N keys of a map"),
    _editor("flatten", 2, 3, "Flatten nested map keys with a prefix"),
    _converter("IsString", 1, 1, "Test whether value is a string"),
    _converter("IsInt", 1, 1, "Test whether value is an integer"),
    _converter("IsBool", 1, 1, "Test whether value is a boolean"),
    _converter("IsDouble", 1, 1, "Test whether value is a float"),
    _converter("IsMap", 1, 1, "Test whether value is a map"),
    _converter("IsList", 1, 1, "Test whether value is a list"),
    _converter("IsEmpty", 1, 1, "Test whether value is empty"),
    _converter("IsNull", 1, 1, "Test whether value is nil"),
    _converter("Int", 1, 1, "Convert to integer"),
    _converter("Double", 1, 1, "Convert to float"),
    _converter("String", 1, 1, "Convert to string"),
    _converter("Len", 1, 1, "Length of string, list or map"),
    _converter("Substr", 2, 3, "Extract substring by start and end offsets"),
    _converter("ToLowerCase", 1, 1, "Lowercase a string"),
    _converter("ToUpperCase", 1, 1, "Uppercase a string"),
    _converter("Trim", 1, 2, "Trim whitespace or cutset"),
    _converter("TrimPrefix", 2, 2, "Remove a string prefix"),
    _converter("TrimSuffix", 2, 2, "Remove a string suffix"),
    _converter("HasPrefix", 2, 2, "Test string prefix"),
    _converter("HasSuffix", 2, 2, "Test string suffix"),
    _converter("Contains", 2, 2, "Test substring membership"),
    _converter("Matches", 2, 2, "Test regex match"),
    _converter("Split", 2, 2, "Split a string into a list"),
    _converter("Concat", 1, 16, "Concatenate string arguments"),
    _converter("Index", 2, 2, "Index a list or map"),
    _converter("Keys", 1, 1, "List map keys"),
    _converter("Values", 1, 1, "List map values"),
    _converter("Sha256", 1, 1, "SHA-256 hex digest of a string"),
    _converter("ParseJSON", 1, 1, "Parse a JSON document into a map"),
    _converter("ExtractPatterns", 2, 2, "Extract named regex capture groups"),
)

FUNCTIONS: dict[str, FunctionSpec] = {spec.name: spec for spec in _SPECS}

_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*][^)]*\)[+*{]")


def _compile_regex(pattern: Any, line: int, col: int) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise OttlError("OTTL-TYPE", "regex pattern must be a non-empty string", line, col)
    if len(pattern) > 512:
        raise OttlError("OTTL-COMPLEXITY", "regex pattern exceeds 512 characters", line, col)
    if _NESTED_QUANTIFIER.search(pattern):
        raise OttlError(
            "OTTL-REGEX-RISK", "nested quantifier in regex risks quadratic backtracking", line, col
        )
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise OttlError("OTTL-REGEX", f"invalid regex: {exc}", line, col) from exc


def _require_string(value: Any, func: str, line: int, col: int) -> str:
    if not isinstance(value, str):
        raise OttlError("OTTL-TYPE", f"{func} requires a string argument", line, col)
    if len(value) > MAX_STRING_LENGTH:
        raise OttlError("OTTL-COMPLEXITY", f"{func} input exceeds maximum length", line, col)
    return value


def _require_map(value: Any, func: str, line: int, col: int) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise OttlError("OTTL-TYPE", f"{func} requires a map argument", line, col)
    return value


def _require_int(value: Any, func: str, line: int, col: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise OttlError("OTTL-TYPE", f"{func} requires an integer argument", line, col)
    return value


def _target(
    call: CallExpr, arg_index: int, ctx: EvalContext, create: bool = False
) -> tuple[Any, str | int, PathExpr]:
    raw = call.args[arg_index]
    if not isinstance(raw, PathExpr):
        raise OttlError(
            "OTTL-PATH",
            f"{call.name} requires an addressable path as argument {arg_index + 1}",
            call.span.line,
            call.span.col,
        )
    parent, key = ctx.resolve_target(raw, create=create)
    return parent, key, raw


def _assign(parent: Any, key: str | int, value: Any) -> None:
    if isinstance(parent, TelemetryRecord):
        setattr(parent, str(key), deepcopy(value))
    else:
        parent[key] = deepcopy(value)


def _write(ctx: EvalContext, path: PathExpr, parent: Any, key: str | int, value: Any) -> None:
    _assign(parent, key, value)
    ctx.paths_written.add(format_path(path))


def _read_target(parent: Any, key: str | int, func: str, line: int, col: int) -> dict[str, Any]:
    if isinstance(parent, TelemetryRecord):
        value = getattr(parent, str(key))
    elif isinstance(parent, dict) and key in parent:
        value = parent[key]
    else:
        raise OttlError("OTTL-PATH", f"path segment '{key}' not found", line, col)
    return _require_map(value, func, line, col)


def _apply_editor(name: str, call: CallExpr, args: list[Any], ctx: EvalContext) -> None:
    line, col = call.span.line, call.span.col
    if name in ("set", "upsert"):
        parent, key, path = _target(call, 0, ctx, create=True)
        _write(ctx, path, parent, key, args[1])
        return
    if name == "delete_key":
        parent, key, path = _target(call, 0, ctx)
        if isinstance(parent, TelemetryRecord):
            _assign(parent, key, None)
        elif isinstance(parent, dict) and key in parent:
            del parent[key]
        else:
            raise OttlError("OTTL-PATH", "delete_key target does not exist", line, col)
        ctx.paths_written.add(format_path(path))
        return
    if name == "delete_matching_keys":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        pattern = _compile_regex(args[1], line, col)
        for key in list(mapping):
            if pattern.search(key):
                del mapping[key]
        ctx.paths_written.add(format_path(path))
        return
    if name == "keep_keys":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        if not isinstance(args[1], list) or not all(isinstance(k, str) for k in args[1]):
            raise OttlError("OTTL-TYPE", "keep_keys requires a list of string keys", line, col)
        allowed = set(args[1])
        for key in list(mapping):
            if key not in allowed:
                del mapping[key]
        ctx.paths_written.add(format_path(path))
        return
    if name == "replace_pattern":
        parent, key, path = _target(call, 0, ctx)
        if isinstance(parent, TelemetryRecord):
            current_value = getattr(parent, str(key))
        elif isinstance(parent, dict) and key in parent:
            current_value = parent[key]
        else:
            raise OttlError("OTTL-PATH", f"path segment '{key}' not found", line, col)
        text = _require_string(current_value, name, line, col)
        pattern = _compile_regex(args[1], line, col)
        replacement = _require_string(args[2], name, line, col)
        _write(ctx, path, parent, key, pattern.sub(replacement, text, count=1))
        return
    if name == "replace_all_patterns":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        pattern = _compile_regex(args[1], line, col)
        replacement = _require_string(args[2], name, line, col)
        for key, value in list(mapping.items()):
            if isinstance(value, str):
                mapping[key] = pattern.sub(replacement, value)
        ctx.paths_written.add(format_path(path))
        return
    if name == "truncate_all":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        limit = _require_int(args[1], name, line, col)
        if limit < 0:
            raise OttlError("OTTL-TYPE", "truncate_all limit must be non-negative", line, col)
        for key, value in list(mapping.items()):
            if isinstance(value, str):
                mapping[key] = value[:limit]
        ctx.paths_written.add(format_path(path))
        return
    if name == "limit":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        count = _require_int(args[1], name, line, col)
        if count < 0:
            raise OttlError("OTTL-TYPE", "limit count must be non-negative", line, col)
        for key in list(mapping)[count:]:
            del mapping[key]
        ctx.paths_written.add(format_path(path))
        return
    if name == "flatten":
        parent, key, path = _target(call, 0, ctx)
        mapping = _read_target(parent, key, name, line, col)
        prefix = _require_string(args[1], name, line, col)
        max_depth = _require_int(args[2], name, line, col) if len(args) > 2 else 1
        if max_depth < 1 or max_depth > 8:
            raise OttlError("OTTL-TYPE", "flatten depth must be between 1 and 8", line, col)
        flattened = _flatten_map(mapping, prefix, max_depth, line, col)
        mapping.clear()
        mapping.update(flattened)
        ctx.paths_written.add(format_path(path))
        return
    raise OttlError("OTTL-FUNCTION", f"unknown editor '{name}'", line, col)


def _flatten_map(
    mapping: dict[str, Any], prefix: str, max_depth: int, line: int, col: int
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in mapping.items():
        full_key = f"{prefix}{key}"
        if len(result) >= MAX_ITERATIONS:
            raise OttlError("OTTL-COMPLEXITY", "flatten output exceeds key limit", line, col)
        if isinstance(value, dict) and max_depth > 1:
            result.update(_flatten_map(value, f"{full_key}.", max_depth - 1, line, col))
        else:
            result[full_key] = value
    return result


def _call_converter(name: str, args: list[Any], line: int, col: int) -> Any:
    if name in ("IsString", "IsInt", "IsBool", "IsDouble", "IsMap", "IsList", "IsEmpty", "IsNull"):
        value = args[0]
        checks = {
            "IsString": lambda x: isinstance(x, str),
            "IsInt": lambda x: isinstance(x, int) and not isinstance(x, bool),
            "IsBool": lambda x: isinstance(x, bool),
            "IsDouble": lambda x: isinstance(x, float),
            "IsMap": lambda x: isinstance(x, dict),
            "IsList": lambda x: isinstance(x, list),
            "IsEmpty": lambda x: x is None or (hasattr(x, "__len__") and len(x) == 0),
            "IsNull": lambda x: x is None,
        }
        return checks[name](value)
    if name == "Int":
        value = args[0]
        if isinstance(value, bool):
            raise OttlError("OTTL-CONVERT", "Int cannot convert a boolean", line, col)
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise OttlError("OTTL-CONVERT", f"Int conversion failed: {exc}", line, col) from exc
    if name == "Double":
        try:
            return float(args[0])
        except (TypeError, ValueError) as exc:
            raise OttlError("OTTL-CONVERT", f"Double conversion failed: {exc}", line, col) from exc
    if name == "String":
        if args[0] is None:
            return ""
        if isinstance(args[0], (dict, list)):
            return json.dumps(args[0], sort_keys=True, ensure_ascii=False)
        if isinstance(args[0], bool):
            return "true" if args[0] else "false"
        return str(args[0])
    if name == "Len":
        value = args[0]
        if not isinstance(value, (str, list, dict)):
            raise OttlError("OTTL-TYPE", "Len requires a string, list or map", line, col)
        return len(value)
    if name == "Substr":
        text = _require_string(args[0], name, line, col)
        start = _require_int(args[1], name, line, col)
        end = _require_int(args[2], name, line, col) if len(args) > 2 else len(text)
        if start < 0 or end < start:
            raise OttlError("OTTL-TYPE", "Substr offsets are invalid", line, col)
        return text[start:end]
    if name == "ToLowerCase":
        return _require_string(args[0], name, line, col).lower()
    if name == "ToUpperCase":
        return _require_string(args[0], name, line, col).upper()
    if name == "Trim":
        text = _require_string(args[0], name, line, col)
        return text.strip(args[1]) if len(args) > 1 and isinstance(args[1], str) else text.strip()
    if name == "TrimPrefix":
        return _require_string(args[0], name, line, col).removeprefix(
            _require_string(args[1], name, line, col)
        )
    if name == "TrimSuffix":
        return _require_string(args[0], name, line, col).removesuffix(
            _require_string(args[1], name, line, col)
        )
    if name == "HasPrefix":
        return _require_string(args[0], name, line, col).startswith(
            _require_string(args[1], name, line, col)
        )
    if name == "HasSuffix":
        return _require_string(args[0], name, line, col).endswith(
            _require_string(args[1], name, line, col)
        )
    if name == "Contains":
        return _require_string(args[1], name, line, col) in _require_string(
            args[0], name, line, col
        )
    if name == "Matches":
        text = _require_string(args[0], name, line, col)
        return _compile_regex(args[1], line, col).search(text) is not None
    if name == "Split":
        text = _require_string(args[0], name, line, col)
        sep = _require_string(args[1], name, line, col)
        if not sep:
            raise OttlError("OTTL-TYPE", "Split separator cannot be empty", line, col)
        return text.split(sep)
    if name == "Concat":
        return "".join(_require_string(part, name, line, col) for part in args)
    if name == "Index":
        container, key = args[0], args[1]
        if isinstance(container, dict) and isinstance(key, str) and key in container:
            return container[key]
        if isinstance(container, list) and isinstance(key, int) and 0 <= key < len(container):
            return container[key]
        raise OttlError("OTTL-PATH", "Index target or key not found", line, col)
    if name == "Keys":
        return list(_require_map(args[0], name, line, col))
    if name == "Values":
        return list(_require_map(args[0], name, line, col).values())
    if name == "Sha256":
        text = _require_string(args[0], name, line, col)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()
    if name == "ParseJSON":
        text = _require_string(args[0], name, line, col)
        try:
            parsed = json.loads(text)
        except ValueError as exc:
            raise OttlError("OTTL-CONVERT", f"ParseJSON failed: {exc}", line, col) from exc
        if not isinstance(parsed, dict):
            raise OttlError("OTTL-CONVERT", "ParseJSON requires a JSON object", line, col)
        return parsed
    if name == "ExtractPatterns":
        text = _require_string(args[0], name, line, col)
        pattern = _compile_regex(args[1], line, col)
        match = pattern.search(text)
        if match is None:
            return {}
        return {key: value for key, value in match.groupdict().items() if value is not None}
    raise OttlError("OTTL-FUNCTION", f"unknown converter '{name}'", line, col)


def evaluate_call(call: CallExpr, ctx: EvalContext) -> Any:
    spec = FUNCTIONS.get(call.name)
    if spec is None:
        lowered = call.name.lower()
        matches = [name for name in FUNCTIONS if name.lower() == lowered]
        if matches:
            raise OttlError(
                "OTTL-FUNCTION-CASE",
                f"function '{call.name}' has wrong case; OTTL spelling is '{matches[0]}'",
                call.span.line,
                call.span.col,
            )
        raise OttlError(
            "OTTL-FUNCTION",
            f"unsupported or unknown OTTL function '{call.name}'",
            call.span.line,
            call.span.col,
        )
    if not (spec.min_args <= len(call.args) <= spec.max_args):
        raise OttlError(
            "OTTL-ARITY",
            f"{call.name} expects {spec.min_args}-{spec.max_args} arguments, got {len(call.args)}",
            call.span.line,
            call.span.col,
        )
    from .evaluator import evaluate_expr

    if spec.kind == "editor":
        evaluated = [evaluate_expr(arg, ctx) for arg in call.args[1:]]
        _apply_editor(spec.name, call, [call.args[0], *evaluated], ctx)
        return None
    args = [evaluate_expr(arg, ctx) for arg in call.args]
    return _call_converter(spec.name, args, call.span.line, call.span.col)
