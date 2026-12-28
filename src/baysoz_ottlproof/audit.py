# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic OTTL pipeline simulation, witness oracle and SARIF 2.1.0 emitter.

Attribution: Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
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
)
from .attribution import ATTRIBUTION, CONTACT, PRODUCT, SARIF_SCHEMA, VENDOR, VERSION
from .config import CollectorConfig, RedactionRule, StatementBlock, load_config
from .errors import OttlError
from .evaluator import (
    EvalContext,
    TelemetryRecord,
    evaluate_expr,
    evaluate_statement,
    format_path,
)
from .parser import parse_condition, parse_statement
from .redaction import DetectedSensitive, normalize_key, scan_record
from .rules import RULES, SARIF_LEVEL, SEVERITY_ORDER, Rule, rule_for
from .witnesses import witness_corpus

_HIGH_CARD_KEYS = (
    "url.full",
    "http.target",
    "http.request.header.user_agent",
    "enduser.id",
    "user.id",
    "session.id",
    "request.body",
    "db.statement",
    "exception.message",
    "customer.order_id",
    "raw_body",
    "authorization",
    "cookie",
)
_DESTRUCTIVE_KEY_RE = re.compile(r"^(?:\.\*|\.\+|.*\.\*)$")
_DEFAULT_SAFE_RESOURCE = frozenset(
    {"service.name", "service.version", "deployment.environment.name", "cloud.provider"}
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    location: str
    statement: str
    witness_id: str
    remediation: str
    fingerprint: str
    properties: dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class AuditResult:
    config_path: str
    findings: tuple[Finding, ...]
    statistics: dict[str, int | dict[str, int]]
    rules_catalog: tuple[Rule, ...]

    def counts_by_severity(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts

    def threshold_exceeded(self, threshold: str) -> bool:
        if threshold == "none":
            return False
        floor = SEVERITY_ORDER[threshold]
        return any(SEVERITY_ORDER[f.severity] >= floor for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": PRODUCT,
            "version": VERSION,
            "attribution": ATTRIBUTION,
            "config": self.config_path,
            "summary": {
                "findings": len(self.findings),
                "by_severity": self.counts_by_severity(),
                "statistics": self.statistics,
            },
            "findings": [self._finding_dict(f) for f in self.findings],
        }

    @staticmethod
    def _finding_dict(finding: Finding) -> dict[str, object]:
        return {
            "rule_id": finding.rule_id,
            "severity": finding.severity,
            "message": finding.message,
            "location": finding.location,
            "statement": finding.statement,
            "witness_id": finding.witness_id,
            "remediation": finding.remediation,
            "fingerprint": finding.fingerprint,
            "properties": finding.properties,
        }

    def to_text(self) -> str:
        lines = [
            f"{PRODUCT} {VERSION} — {VENDOR} <{CONTACT}>",
            f"Config: {self.config_path}",
            "",
        ]
        counts = self.counts_by_severity()
        stats = self.statistics
        lines.append(
            "Witnesses: {witnesses} evaluated, {dropped} dropped | "
            "Statements: {applied} applied, {skipped} skipped, {errored} errored | "
            "Sensitive slots: {before} before, {after} after".format(
                witnesses=stats.get("witnesses_evaluated", 0),
                dropped=stats.get("witnesses_dropped", 0),
                applied=stats.get("statements_applied", 0),
                skipped=stats.get("statements_skipped", 0),
                errored=stats.get("statements_errored", 0),
                before=stats.get("sensitive_slots_before", 0),
                after=stats.get("sensitive_slots_after", 0),
            )
        )
        lines.append("")
        if not self.findings:
            lines.append("PASS: zero findings across all adversarial witnesses.")
            return "\n".join(lines)
        lines.append(f"FINDINGS: {len(self.findings)} "
                     f"(critical={counts['critical']}, high={counts['high']}, "
                     f"medium={counts['medium']}, low={counts['low']})")
        lines.append("")
        for finding in self.findings:
            lines.append(
                f"[{finding.severity.upper()}] {finding.rule_id} @ {finding.location} "
                f"(witness={finding.witness_id})"
            )
            lines.append(f"  {finding.message}")
            lines.append(f"  fix: {finding.remediation}")
        lines.append("")
        lines.append(f"Attribution: {ATTRIBUTION}")
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, object]:
        triggered = {f.rule_id for f in self.findings}
        rule_entries: list[dict[str, object]] = []
        for rule in self.rules_catalog:
            if rule.rule_id not in triggered:
                continue
            rule_entries.append(
                {
                    "id": rule.rule_id,
                    "name": rule.rule_id.replace("-", "_"),
                    "shortDescription": {"text": rule.title},
                    "fullDescription": {"text": f"{rule.title} ({rule.cwe})"},
                    "help": {"text": rule.remediation},
                    "properties": {
                        "cwe": rule.cwe,
                        "severity": rule.severity,
                        "security-severity": _security_severity(rule.severity),
                        "tags": ["security", "opentelemetry", "ottl", rule.cwe],
                        "evidence": rule.evidence,
                    },
                }
            )
        results: list[dict[str, object]] = []
        for finding in self.findings:
            location, line, col = _split_location(finding.location)
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVEL[finding.severity],
                    "message": {"text": finding.message},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": location},
                                "region": {"startLine": line, "startColumn": col},
                            }
                        }
                    ],
                    "partialFingerprints": {"baysozOttlproof/v1": finding.fingerprint},
                    "properties": {
                        "severity": finding.severity,
                        "statement": finding.statement,
                        "witness_id": finding.witness_id,
                        "remediation": finding.remediation,
                        "cwe": RULES[finding.rule_id].cwe,
                        **finding.properties,
                    },
                }
            )
        return {
            "$schema": SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": PRODUCT,
                            "version": VERSION,
                            "organization": VENDOR,
                            "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-ottlproof",
                            "rules": rule_entries,
                            "properties": {
                                "attribution": ATTRIBUTION,
                                "contact": CONTACT,
                            },
                        }
                    },
                    "results": results,
                    "properties": {
                        "attribution": ATTRIBUTION,
                        "config": self.config_path,
                        "statistics": self.statistics,
                    },
                }
            ],
        }


def _security_severity(severity: str) -> str:
    return {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0"}[severity]


def _split_location(location: str) -> tuple[str, int, int]:
    file_part, _, suffix = location.rpartition(":")
    parts = suffix.split(":")
    if len(parts) == 2:
        try:
            return file_part, int(parts[0]), int(parts[1])
        except ValueError:
            pass
    return location or "<config>", 1, 1


class _Locator:
    def __init__(self, config_text: str, config_path: str) -> None:
        self._lines = config_text.splitlines()
        self._config_path = config_path
        self._cursor = 0

    def locate(self, needle: str) -> str:
        if not needle:
            return f"{self._config_path}:1:1"
        probe = needle.strip().splitlines()[0].strip()
        for index in range(self._cursor, len(self._lines)):
            if probe and probe in self._lines[index]:
                self._cursor = index + 1
                column = self._lines[index].find(probe) + 1
                return f"{self._config_path}:{index + 1}:{column}"
        for index, line in enumerate(self._lines):
            if probe and probe in line:
                return f"{self._config_path}:{index + 1}:{line.find(probe) + 1}"
        return f"{self._config_path}:1:1"


def _fingerprint(rule_id: str, statement: str, witness_id: str, detail: str) -> str:
    payload = f"{rule_id}\x00{statement}\x00{witness_id}\x00{detail}"
    return hashlib.sha256(payload.encode("utf-8", "replace")).hexdigest()[:24]


class _AuditEngine:
    def __init__(self, config_text: str, config_path: str) -> None:
        self.config_text = config_text
        self.config_path = config_path
        self.locator = _Locator(config_text, config_path)
        self.findings: list[Finding] = []
        self.stats: dict[str, int] = {
            "witnesses_evaluated": 0,
            "witnesses_dropped": 0,
            "statements_evaluated": 0,
            "statements_applied": 0,
            "statements_skipped": 0,
            "statements_errored": 0,
            "sensitive_slots_before": 0,
            "sensitive_slots_after": 0,
        }

    def add(
        self,
        code: str,
        message: str,
        statement: str,
        witness_id: str,
        detail: str = "",
        severity: str | None = None,
        properties: dict[str, object] | None = None,
        location_hint: str | None = None,
    ) -> None:
        rule = rule_for(code)
        finding = Finding(
            rule_id=rule.rule_id,
            severity=severity or rule.severity,
            message=message,
            location=self.locator.locate(location_hint or statement),
            statement=statement,
            witness_id=witness_id,
            remediation=rule.remediation,
            fingerprint=_fingerprint(rule.rule_id, statement, witness_id, detail or message),
            properties=properties or {},
        )
        if not any(existing.fingerprint == finding.fingerprint for existing in self.findings):
            self.findings.append(finding)

    def parse_failures(
        self, cfg: CollectorConfig
    ) -> tuple[dict[int, list[Statement]], dict[int, list[Expr]]]:
        """Parse all statements and conditions, emitting diagnostics for failures.

        Returns parsed statements keyed by (processor, signal, context) for simulation.
        """
        parsed: dict[int, Statement] = {}
        parsed_conditions: dict[int, Expr] = {}
        for block in cfg.blocks:
            for condition in block.conditions:
                key = id(block)
                try:
                    parsed_conditions.setdefault(key, []).append(parse_condition(condition))
                except OttlError as exc:
                    self._diagnostic(exc, condition, block.processor, block.signal)
            for statement in block.statements:
                key = id(block)
                try:
                    parsed.setdefault(key, []).append(parse_statement(statement))
                except OttlError as exc:
                    self._diagnostic(exc, statement, block.processor, block.signal)
                self._static_statement_checks(statement, block)
        for rule in cfg.filters:
            for condition in rule.conditions:
                try:
                    parse_condition(condition)
                except OttlError as exc:
                    self._diagnostic(exc, condition, rule.processor, rule.signal)
        for redaction in cfg.redactions:
            for key_name, value, is_regex in redaction.blocked_values:
                if is_regex:
                    try:
                        re.compile(key_name)
                    except re.error:
                        self.add(
                            "OTTL-REGEX",
                            f"redaction processor '{redaction.processor}' has invalid key regex",
                            key_name,
                            "config-static",
                        )
                    try:
                        re.compile(value)
                    except re.error:
                        self.add(
                            "OTTL-REGEX",
                            f"redaction processor '{redaction.processor}' has invalid value regex",
                            value,
                            "config-static",
                        )
        return parsed, parsed_conditions

    def _diagnostic(self, exc: OttlError, source: str, processor: str, signal: str) -> None:
        code = exc.code if exc.code in RULES else "OTTL-SYNTAX"
        self.add(
            code,
            f"processor '{processor}' ({signal}): {exc.message}",
            source,
            "config-static",
            detail=f"{code}:{exc.line}:{exc.col}",
        )

    def _static_statement_checks(self, source: str, block: StatementBlock) -> None:
        try:
            statement = parse_statement(source)
        except OttlError:
            return
        self._check_paths(statement.expr, block)
        if statement.condition is not None:
            self._check_paths(statement.condition, block)
        call = statement.expr
        if isinstance(call, CallExpr) and call.name == "delete_matching_keys":
            if len(call.args) >= 2 and isinstance(call.args[1], Literal):
                pattern = str(call.args[1].value)
                if _DESTRUCTIVE_KEY_RE.fullmatch(pattern):
                    self.add(
                        "OTTL-OVERBROAD-DELETE",
                        f"processor '{block.processor}' deletes all attributes via pattern {pattern!r}",
                        source,
                        "config-static",
                    )
        if isinstance(call, CallExpr) and call.name in ("set", "upsert"):
            if len(call.args) >= 2 and self._is_high_cardinality_expr(call.args[1], block):
                target = format_path(call.args[0]) if isinstance(call.args[0], PathExpr) else "<expr>"
                self.add(
                    "OTTL-CARDINALITY",
                    f"processor '{block.processor}' writes high-cardinality data into '{target}'",
                    source,
                    "config-static",
                    properties={"target": target},
                )
        if isinstance(call, CallExpr) and call.name == "flatten":
            if len(call.args) >= 3 and isinstance(call.args[2], Literal) and int(call.args[2].value) >= 3:
                self.add(
                    "OTTL-CARDINALITY-EXPANSION",
                    f"processor '{block.processor}' flattens nested maps into dynamic high-cardinality keys",
                    source,
                    "config-static",
                )

    def _check_paths(self, expr: Expr, block: StatementBlock) -> None:
        for path in _collect_paths(expr):
            root = path.root
            if block.context in ("log", "span", "metric", "datapoint"):
                allowed = {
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
                signal_root = {
                    "logs": {"body", "log", "severity_text", "severity_number", "links"},
                    "traces": {"span", "trace_id", "span_id", "links"},
                    "metrics": {"metric", "datapoint"},
                    "profiles": set(),
                }[block.signal]
                if root not in allowed or (signal_root and root in ({"span", "log", "metric"} - signal_root)):
                    self.add(
                        "OTTL-CONTEXT",
                        f"processor '{block.processor}' uses path '{format_path(path)}' "
                        f"incompatible with signal '{block.signal}' / context '{block.context}'",
                        block.statements[0] if block.statements else "",
                        "config-static",
                        properties={"path": format_path(path)},
                    )
            if block.context == "resource" and root not in ("resource", "cache"):
                self.add(
                    "OTTL-CONTEXT",
                    f"processor '{block.processor}' uses '{format_path(path)}' in resource context",
                    block.statements[0] if block.statements else "",
                    "config-static",
                    properties={"path": format_path(path)},
                )

    @staticmethod
    def _is_high_cardinality_expr(expr: Expr, block: StatementBlock) -> bool:
        if isinstance(expr, PathExpr):
            rendered = format_path(expr).lower()
            return any(key in rendered for key in _HIGH_CARD_KEYS)
        if isinstance(expr, CallExpr):
            if expr.name in ("Sha256", "Concat", "Substr", "ParseJSON", "String"):
                return any(_AuditEngine._is_high_cardinality_expr(arg, block) for arg in expr.args)
            if expr.name == "Body":
                return True
        return False

    def simulate(self, cfg: CollectorConfig, witnesses: tuple[TelemetryRecord, ...]) -> None:
        parsed, parsed_conditions = self.parse_failures(cfg)
        block_parsed = {id(block): (parsed.get(id(block), []), parsed_conditions.get(id(block), []))
                        for block in cfg.blocks}
        filter_parsed: dict[int, list[Expr]] = {}
        for rule in cfg.filters:
            conditions: list[Expr] = []
            for source in rule.conditions:
                try:
                    conditions.append(parse_condition(source))
                except OttlError:
                    continue
            filter_parsed[id(rule)] = conditions
        for record in witnesses:
            pipeline = cfg.pipelines.get(record.signal)
            if pipeline is None:
                continue
            self.stats["witnesses_evaluated"] += 1
            before = scan_record(record)
            self.stats["sensitive_slots_before"] += len(before)
            current = record.clone()
            dropped = False
            for proc_name in pipeline:
                proc_type = proc_name.split("/", 1)[0]
                if proc_type == "transform":
                    self._run_transform(cfg, proc_name, current, record.witness_id, block_parsed)
                elif proc_type == "filter":
                    dropped = self._run_filter(cfg, proc_name, current, record.witness_id, filter_parsed)
                    if dropped:
                        break
                elif proc_type == "redaction":
                    self._run_redaction(cfg, proc_name, current, record.witness_id)
            after = () if dropped else scan_record(current)
            self.stats["witnesses_dropped"] += int(dropped)
            self.stats["sensitive_slots_after"] += len(after)
            if after:
                self._report_leaks(after, before, cfg, record.witness_id, pipeline[0])
        self._coverage_checks(cfg, witnesses)

    def _run_transform(
        self,
        cfg: CollectorConfig,
        proc_name: str,
        current: TelemetryRecord,
        witness_id: str,
        block_parsed: dict[int, tuple[list[Statement], list[Expr]]],
    ) -> None:
        for block in cfg.blocks:
            if block.processor != proc_name or block.signal != current.signal:
                continue
            statements, conditions = block_parsed.get(id(block), ([], []))
            ctx = EvalContext(current, block.context)
            block_active = True
            for condition, source in zip(conditions, block.conditions, strict=False):
                try:
                    if not evaluate_expr(condition, ctx):
                        block_active = False
                        break
                except OttlError as exc:
                    self._error_finding(
                        exc, source, proc_name, witness_id, "condition", block.error_mode
                    )
                    block_active = False
                    break
            if not block_active:
                self.stats["statements_skipped"] += len(statements)
                continue
            for statement, source in zip(statements, block.statements, strict=False):
                self.stats["statements_evaluated"] += 1
                result = evaluate_statement(statement, current, block.context, block.error_mode)
                if result.status == "applied":
                    self.stats["statements_applied"] += 1
                elif result.status == "skipped":
                    self.stats["statements_skipped"] += 1
                else:
                    self.stats["statements_errored"] += 1
                    self._error_finding_from_result(
                        result, source, proc_name, witness_id, block.error_mode
                    )

    def _error_finding(
        self,
        exc: OttlError,
        source: str,
        proc_name: str,
        witness_id: str,
        kind: str,
        error_mode: str = "ignore",
    ) -> None:
        if kind == "condition" and error_mode in ("ignore", "silent"):
            code = "OTTL-CONDITION-FALLTHROUGH"
            message = (
                f"processor '{proc_name}' condition failed ({exc.code}: {exc.message}); "
                "protective statement skipped"
            )
        elif error_mode == "silent":
            code = "OTTL-SILENT-ERROR"
            message = f"processor '{proc_name}' silently suppressed error ({exc.code}: {exc.message})"
        else:
            code = "OTTL-IGNORE-UNOBSERVABLE"
            message = f"processor '{proc_name}' statement failed ({exc.code}: {exc.message})"
        self.add(code, message, source, witness_id, detail=f"{kind}:{exc.code}:{exc.message}",
                 properties={"error_mode": error_mode, "error_code": exc.code})

    def _error_finding_from_result(
        self, result: Any, source: str, proc_name: str, witness_id: str, error_mode: str
    ) -> None:
        properties = {"error_mode": error_mode, "error_code": result.error_code}
        if result.status == "aborted":
            self.add(
                "OTTL-PROPAGATE-ABORT",
                f"processor '{proc_name}' aborted record ({result.error_code}: {result.error_message})",
                source,
                witness_id,
                detail=f"abort:{result.error_code}:{result.error_message}",
                properties={"error_mode": "propagate"},
            )
        elif result.error_code in RULES:
            self.add(
                result.error_code or "OTTL-SYNTAX",
                f"processor '{proc_name}' ({error_mode}) swallowed error "
                f"({result.error_code}: {result.error_message})",
                source,
                witness_id,
                detail=f"cause:{result.error_code}:{result.error_message}",
                properties={"root_cause_code": result.error_code, **properties},
            )
        elif error_mode == "silent":
            self.add(
                "OTTL-SILENT-ERROR",
                f"processor '{proc_name}' silently suppressed error "
                f"({result.error_code}: {result.error_message})",
                source,
                witness_id,
                detail=f"silent:{result.error_code}:{result.error_message}",
                properties=properties,
            )
        else:
            self.add(
                "OTTL-IGNORE-UNOBSERVABLE",
                f"processor '{proc_name}' swallowed error "
                f"({result.error_code}: {result.error_message})",
                source,
                witness_id,
                detail=f"error:{result.error_code}:{result.error_message}",
                properties=properties,
            )

    def _run_filter(
        self,
        cfg: CollectorConfig,
        proc_name: str,
        current: TelemetryRecord,
        witness_id: str,
        filter_parsed: dict[int, list[Expr]],
    ) -> bool:
        for rule in cfg.filters:
            if rule.processor != proc_name or rule.signal != current.signal:
                continue
            ctx = EvalContext(current, "log" if current.signal == "logs" else "span")
            for condition, source in zip(filter_parsed.get(id(rule), []), rule.conditions, strict=False):
                try:
                    if not evaluate_expr(condition, ctx):
                        return True
                except OttlError as exc:
                    self.add(
                        "OTTL-FILTER-FAILOPEN",
                        f"filter '{proc_name}' condition failed ({exc.code}: {exc.message}); "
                        "record forwarded unfiltered",
                        source,
                        witness_id,
                        detail=f"filter:{exc.code}:{exc.message}",
                        properties={"error_mode": rule.error_mode, "error_code": exc.code},
                    )
        return False

    @staticmethod
    def _run_redaction(
        cfg: CollectorConfig, proc_name: str, current: TelemetryRecord, witness_id: str
    ) -> None:
        del witness_id
        for rule in cfg.redactions:
            if rule.processor != proc_name:
                continue
            for key_pattern, value_pattern, is_regex in rule.blocked_values:
                _apply_redaction_entry(current, key_pattern, value_pattern, is_regex, rule)

    def _report_leaks(
        self,
        after: tuple[DetectedSensitive, ...],
        before: tuple[DetectedSensitive, ...],
        cfg: CollectorConfig,
        witness_id: str,
        location_hint: str = "",
    ) -> None:
        before_keys = {(s.path, s.kind, s.digest) for s in before}
        redaction_rules = cfg.redactions
        for slot in after:
            pre_existing = (slot.path, slot.kind, slot.digest) in before_keys
            statement = f"{slot.path} :: {slot.detector}"
            self.add(
                "OTTL-REDACTION-BYPASS",
                f"{slot.kind} ({slot.detector}, {slot.encoding}) remains in {slot.path}; "
                f"masked evidence {slot.masked}",
                statement,
                witness_id,
                detail=f"bypass:{slot.path}:{slot.digest}",
                location_hint=location_hint,
                properties={
                    "path": slot.path,
                    "kind": slot.kind,
                    "encoding": slot.encoding,
                    "detector": slot.detector,
                    "masked_evidence": slot.masked,
                    "pre_existing": pre_existing,
                },
            )
            if slot.encoding == "base64" and any(not r.redact_all_types for r in redaction_rules):
                self.add(
                    "OTTL-REDACTION-BYTES-BASE64",
                    f"base64 bytesValue secret remains reachable at {slot.path}",
                    statement,
                    witness_id,
                    detail=f"base64:{slot.path}:{slot.digest}",
                    location_hint=location_hint,
                )
            if slot.path.startswith("links") and redaction_rules:
                self.add(
                    "OTTL-REDACTION-LINKS",
                    f"span link attribute retains sensitive value at {slot.path}",
                    statement,
                    witness_id,
                    detail=f"links:{slot.path}:{slot.digest}",
                    location_hint=location_hint,
                )
            if slot.encoding == "unicode":
                self.add(
                    "OTTL-REDACTION-UNICODE",
                    f"unicode-confusable key at {slot.path} bypassed key-name redaction",
                    statement,
                    witness_id,
                    detail=f"unicode:{slot.path}:{slot.digest}",
                    location_hint=location_hint,
                )

    def _coverage_checks(
        self, cfg: CollectorConfig, witnesses: tuple[TelemetryRecord, ...]
    ) -> None:
        for signal, pipeline in cfg.pipelines.items():
            has_stage = any(
                name.split("/", 1)[0] in ("transform", "redaction") for name in pipeline
            )
            if has_stage:
                continue
            signal_witnesses = [w for w in witnesses if w.signal == signal]
            if any(scan_record(w) for w in signal_witnesses):
                self.add(
                    "OTTL-REDACTION-COVERAGE",
                    f"pipeline '{signal}' has no transform or redaction processor",
                    f"service.pipelines.{signal}.processors: [{', '.join(pipeline)}]",
                    "config-static",
                    detail=f"coverage:{signal}",
                )


def _apply_redaction_entry(
    current: TelemetryRecord,
    key_pattern: str,
    value_pattern: str,
    is_regex: bool,
    rule: RedactionRule,
) -> None:
    containers: list[dict[str, Any]] = [current.attributes, current.resource]
    if rule.redact_all_types and isinstance(current.body, dict):
        containers.append(current.body)
    for container in containers:
        for key in list(container):
            if not _key_matches(key, key_pattern, is_regex):
                continue
            value = container[key]
            if isinstance(value, str) and _value_matches(value, value_pattern, is_regex):
                container[key] = "[REDACTED]"
            elif isinstance(value, dict) and rule.redact_all_types and "bytesValue" in value:
                container[key] = "[REDACTED]"


def _key_matches(key: str, pattern: str, is_regex: bool) -> bool:
    if is_regex:
        try:
            return re.search(pattern, key, re.IGNORECASE) is not None
        except re.error:
            return False
    normalized_key = normalize_key(key)
    normalized_pattern = normalize_key(pattern)
    return bool(normalized_pattern) and normalized_pattern in normalized_key


def _value_matches(value: str, pattern: str, is_regex: bool) -> bool:
    if not pattern:
        return True
    if is_regex:
        try:
            return re.search(pattern, value) is not None
        except re.error:
            return False
    return pattern in value


def _collect_paths(expr: Expr) -> list[PathExpr]:
    paths: list[PathExpr] = []
    stack: list[Expr] = [expr]
    while stack:
        node = stack.pop()
        if isinstance(node, PathExpr):
            paths.append(node)
        elif isinstance(node, CallExpr):
            stack.extend(node.args)
        elif isinstance(node, UnaryExpr):
            stack.append(node.operand)
        elif isinstance(node, BinaryExpr):
            stack.extend((node.left, node.right))
        elif isinstance(node, ListExpr):
            stack.extend(node.items)
        elif isinstance(node, MapExpr):
            stack.extend(value for _, value in node.entries)
    return paths


def audit_config(
    config_text: str,
    config_path: str = "<config>",
    witnesses: tuple[TelemetryRecord, ...] | None = None,
) -> AuditResult:
    """Run the full deterministic adversarial audit over a collector configuration."""
    engine = _AuditEngine(config_text, config_path)
    try:
        cfg = load_config(config_text)
    except (OttlError, ValueError) as exc:
        code = exc.code if isinstance(exc, OttlError) else "OTTL-CONFIG"
        engine.add(
            "OTTL-CONFIG" if code == "OTTL-CONFIG" else code,
            f"configuration parse failure: {exc}",
            config_text.splitlines()[0] if config_text.splitlines() else "",
            "config-static",
        )
        return AuditResult(
            config_path, tuple(engine.findings), engine.stats, tuple(RULES.values())
        )
    engine.simulate(cfg, witnesses if witnesses is not None else witness_corpus())
    engine.findings.sort(
        key=lambda f: (
            -SEVERITY_ORDER[f.severity],
            f.rule_id,
            f.witness_id,
            f.location,
            f.fingerprint,
        )
    )
    return AuditResult(config_path, tuple(engine.findings), engine.stats, tuple(RULES.values()))
