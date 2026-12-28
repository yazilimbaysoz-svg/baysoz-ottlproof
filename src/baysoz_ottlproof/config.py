# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""OpenTelemetry Collector configuration extraction for Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass, field

from . import yamlsubset
from .errors import OttlError

SIGNAL_BLOCK_KEYS = {
    "log_statements": ("logs", "log"),
    "logs": ("logs", "log"),
    "span_statements": ("traces", "span"),
    "trace_statements": ("traces", "span"),
    "traces": ("traces", "span"),
    "metric_statements": ("metrics", "datapoint"),
    "metrics": ("metrics", "datapoint"),
    "profile_statements": ("profiles", "log"),
}
VALID_SIGNALS = frozenset({"logs", "traces", "metrics", "profiles"})


@dataclass(frozen=True)
class StatementBlock:
    signal: str
    context: str
    statements: tuple[str, ...]
    conditions: tuple[str, ...]
    processor: str
    error_mode: str


@dataclass(frozen=True)
class FilterRule:
    signal: str
    conditions: tuple[str, ...]
    processor: str
    error_mode: str


@dataclass(frozen=True)
class RedactionRule:
    processor: str
    blocked_values: tuple[tuple[str, str, bool], ...]
    redact_all_types: bool
    allow_all_keys: bool
    allow_all_values: bool
    error_mode: str


@dataclass
class CollectorConfig:
    processors: dict[str, dict[str, object]]
    pipelines: dict[str, tuple[str, ...]]
    blocks: tuple[StatementBlock, ...] = ()
    filters: tuple[FilterRule, ...] = ()
    redactions: tuple[RedactionRule, ...] = ()
    error_modes: dict[str, str] = field(default_factory=dict)
    notes: tuple[str, ...] = ()


def _as_list(value: object, where: str) -> list[object]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    raise OttlError("OTTL-CONFIG", f"{where} must be a sequence")


def _as_strings(value: object, where: str) -> tuple[str, ...]:
    items = _as_list(value, where)
    result: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise OttlError("OTTL-CONFIG", f"{where} entries must be strings")
        result.append(item)
    return tuple(result)


def _processor_name(key: str) -> tuple[str, str]:
    if "/" in key:
        name, _, suffix = key.partition("/")
        return name, suffix
    return key, ""


def _check_error_mode(raw: dict[str, object], processor: str) -> str:
    mode = raw.get("error_mode", "ignore")
    if not isinstance(mode, str) or mode not in ("ignore", "silent", "propagate"):
        raise OttlError(
            "OTTL-CONFIG", f"processor '{processor}' has invalid error_mode {mode!r}"
        )
    return mode


def load_config(source: str) -> CollectorConfig:
    """Parse a collector YAML document into typed OTTL processing blocks."""
    raw = yamlsubset.loads(source)
    processors_raw = raw.get("processors", {})
    if not isinstance(processors_raw, dict):
        raise OttlError("OTTL-CONFIG", "'processors' must be a mapping")
    processors: dict[str, dict[str, object]] = {}
    for key, value in processors_raw.items():
        if not isinstance(value, dict):
            raise OttlError("OTTL-CONFIG", f"processor '{key}' must be a mapping")
        processors[key] = value

    service = raw.get("service", {})
    if not isinstance(service, dict):
        raise OttlError("OTTL-CONFIG", "'service' must be a mapping")
    pipelines_raw = service.get("pipelines", {})
    if not isinstance(pipelines_raw, dict):
        raise OttlError("OTTL-CONFIG", "'service.pipelines' must be a mapping")
    pipelines: dict[str, tuple[str, ...]] = {}
    for signal, body in pipelines_raw.items():
        if signal not in VALID_SIGNALS:
            continue
        if not isinstance(body, dict):
            raise OttlError("OTTL-CONFIG", f"pipeline '{signal}' must be a mapping")
        pipelines[signal] = _as_strings(body.get("processors", []), f"pipelines.{signal}.processors")
        for proc in pipelines[signal]:
            if proc not in processors:
                raise OttlError("OTTL-CONFIG", f"pipeline '{signal}' references unknown processor '{proc}'")

    blocks: list[StatementBlock] = []
    filters: list[FilterRule] = []
    redactions: list[RedactionRule] = []
    error_modes: dict[str, str] = {}
    notes: list[str] = []

    for proc_name, body in processors.items():
        proc_type, _ = _processor_name(proc_name)
        mode = _check_error_mode(body, proc_name)
        error_modes[proc_name] = mode
        if proc_type == "transform":
            for key, (signal, default_context) in SIGNAL_BLOCK_KEYS.items():
                if key not in body:
                    continue
                entries = _as_list(body[key], f"{proc_name}.{key}")
                for entry in entries:
                    if not isinstance(entry, dict):
                        raise OttlError("OTTL-CONFIG", f"{proc_name}.{key} entries must be mappings")
                    context = str(entry.get("context", default_context))
                    blocks.append(
                        StatementBlock(
                            signal=signal,
                            context=context,
                            statements=_as_strings(
                                entry.get("statements", []), f"{proc_name}.{key}.statements"
                            ),
                            conditions=_as_strings(
                                entry.get("conditions", []), f"{proc_name}.{key}.conditions"
                            ),
                            processor=proc_name,
                            error_mode=str(entry.get("error_mode", mode)),
                        )
                    )
        elif proc_type == "filter":
            for signal in VALID_SIGNALS:
                if signal not in body:
                    continue
                entry = body[signal]
                if not isinstance(entry, dict):
                    raise OttlError("OTTL-CONFIG", f"{proc_name}.{signal} must be a mapping")
                filters.append(
                    FilterRule(
                        signal=signal,
                        conditions=_as_strings(
                            entry.get("conditions", []), f"{proc_name}.{signal}.conditions"
                        ),
                        processor=proc_name,
                        error_mode=str(entry.get("error_mode", mode)),
                    )
                )
        elif proc_type == "redaction":
            blocked: list[tuple[str, str, bool]] = []
            for item in _as_list(body.get("blocked_values", []), f"{proc_name}.blocked_values"):
                if not isinstance(item, dict):
                    raise OttlError("OTTL-CONFIG", "blocked_values entries must be mappings")
                key = str(item.get("key", ""))
                value = str(item.get("value", ""))
                is_regex = bool(item.get("regex", False))
                blocked.append((key, value, is_regex))
            redactions.append(
                RedactionRule(
                    processor=proc_name,
                    blocked_values=tuple(blocked),
                    redact_all_types=bool(body.get("redact_all_types", False)),
                    allow_all_keys=bool(body.get("allow_all_keys", False)),
                    allow_all_values=bool(body.get("allow_all_values", False)),
                    error_mode=mode,
                )
            )
        elif proc_type not in ("batch", "memory_limiter", "resourcedetection", "resource"):
            notes.append(f"opaque processor '{proc_name}' modeled as pass-through")

    return CollectorConfig(
        processors=processors,
        pipelines=pipelines,
        blocks=tuple(blocks),
        filters=tuple(filters),
        redactions=tuple(redactions),
        error_modes=error_modes,
        notes=tuple(notes),
    )
