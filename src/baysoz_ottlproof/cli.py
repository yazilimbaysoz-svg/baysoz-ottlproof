# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Command-line interface for Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import argparse
from dataclasses import fields
import json
from pathlib import Path
import sys
from typing import Any

from .attribution import ATTRIBUTION, CONTACT, PRODUCT, VENDOR
from .audit import audit_config
from .errors import OttlError
from .evaluator import TelemetryRecord, evaluate_statement
from .parser import parse_statement
from .rules import RULES
from .witnesses import witness_corpus

_EPILOG = f"Attribution: {VENDOR} <{CONTACT}> | {ATTRIBUTION}"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PRODUCT,
        description=(
            "Offline OpenTelemetry Transformation Language (OTTL) conformance, "
            f"redaction-bypass, cardinality-risk and adversarial-witness oracle. {ATTRIBUTION}"
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=ATTRIBUTION,
        help="show version and Baysöz Labs attribution",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser(
        "audit",
        help="audit a collector config against adversarial OTLP witnesses",
        description=f"Deterministic OTTL audit with SARIF 2.1.0 CI gates. {ATTRIBUTION}",
        epilog=_EPILOG,
    )
    audit.add_argument("--config", required=True, help="path to OpenTelemetry Collector YAML")
    audit.add_argument(
        "--format", choices=("text", "json", "sarif"), default="text", help="report format"
    )
    audit.add_argument("--output", help="write report to file instead of stdout")
    audit.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="high",
        help="minimum severity that fails the CI gate (default: high)",
    )
    audit.add_argument("--witnesses", help="optional JSON file of custom OTLP witness records")

    explain = sub.add_parser(
        "explain",
        help="parse and evaluate a single OTTL statement against a JSON record",
        description=f"Explain one OTTL statement on a record. {ATTRIBUTION}",
        epilog=_EPILOG,
    )
    explain.add_argument("--statement", required=True, help="OTTL statement to evaluate")
    explain.add_argument(
        "--context",
        default="log",
        choices=("log", "span", "metric", "datapoint", "resource"),
        help="OTTL statement context",
    )
    explain.add_argument("--record", help="optional JSON telemetry record")
    explain.add_argument("--output", help="write report to file instead of stdout")

    witnesses = sub.add_parser(
        "witnesses",
        help="emit the deterministic adversarial witness corpus",
        description=f"Emit deterministic hostile OTLP witnesses. {ATTRIBUTION}",
        epilog=_EPILOG,
    )
    witnesses.add_argument("--output", help="write witness corpus to file instead of stdout")

    rules = sub.add_parser(
        "rules",
        help="list deterministic rule catalog",
        description=f"Rule catalog with CWE mappings and remediation. {ATTRIBUTION}",
        epilog=_EPILOG,
    )
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.add_argument("--output", help="write catalog to file instead of stdout")
    return parser


def _load_witnesses(path: str | None) -> tuple[TelemetryRecord, ...]:
    if path is None:
        return witness_corpus()
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, list):
        raise OttlError("OTTL-CONFIG", "witness file must contain a JSON list of records")
    allowed = {f.name for f in fields(TelemetryRecord)}
    records: list[TelemetryRecord] = []
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise OttlError("OTTL-CONFIG", f"witness #{index} must be a JSON object")
        unknown = set(item) - allowed
        if unknown:
            raise OttlError(
                "OTTL-CONFIG", f"witness #{index} has unknown fields: {sorted(unknown)}"
            )
        signal = str(item.get("signal", "logs"))
        records.append(
            TelemetryRecord(
                witness_id=str(item.get("witness_id", f"custom-{index}")),
                signal=signal,
                resource=dict(item.get("resource") or {}),
                attributes=dict(item.get("attributes") or {}),
                body=item.get("body"),
                severity_text=str(item.get("severity_text", "")),
                severity_number=int(item.get("severity_number", 0)),
                span_name=str(item.get("span_name", "")),
                trace_id=str(item.get("trace_id", "")),
                span_id=str(item.get("span_id", "")),
                links=list(item.get("links") or []),
                cache=dict(item.get("cache") or {}),
            )
        )
    return tuple(records)


def _emit(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")


def _cmd_audit(args: argparse.Namespace) -> int:
    config_path = Path(args.config)
    config_text = config_path.read_text(encoding="utf-8")
    witnesses = _load_witnesses(args.witnesses)
    result = audit_config(config_text, str(config_path), witnesses)
    if args.format == "json":
        report = json.dumps(result.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)
    elif args.format == "sarif":
        report = json.dumps(result.to_sarif(), indent=2, sort_keys=True, ensure_ascii=False)
    else:
        report = result.to_text()
    _emit(report, args.output)
    return 1 if result.threshold_exceeded(args.fail_on) else 0


def _cmd_explain(args: argparse.Namespace) -> int:
    try:
        statement = parse_statement(args.statement)
    except OttlError as exc:
        _emit(json.dumps({"status": "parse_error", "attribution": ATTRIBUTION,
                          "diagnostic": exc.as_dict()}, indent=2, sort_keys=True), args.output)
        return 1
    if args.record:
        raw = json.loads(Path(args.record).read_text(encoding="utf-8"))
        record = TelemetryRecord(
            witness_id=str(raw.get("witness_id", "explain")),
            signal=str(raw.get("signal", "logs")),
            resource=dict(raw.get("resource") or {}),
            attributes=dict(raw.get("attributes") or {}),
            body=raw.get("body"),
            severity_text=str(raw.get("severity_text", "")),
            severity_number=int(raw.get("severity_number", 0)),
            span_name=str(raw.get("span_name", "")),
            trace_id=str(raw.get("trace_id", "")),
            span_id=str(raw.get("span_id", "")),
            links=list(raw.get("links") or []),
            cache=dict(raw.get("cache") or {}),
        )
    else:
        record = TelemetryRecord(
            witness_id="explain",
            signal="logs",
            resource={"service.name": "demo"},
            attributes={"http.request.method": "GET"},
            body="sample",
        )
    working = record.clone()
    outcome = evaluate_statement(statement, working, args.context, "propagate")
    payload: dict[str, Any] = {
        "attribution": ATTRIBUTION,
        "statement": args.statement,
        "context": args.context,
        "status": outcome.status,
        "error_code": outcome.error_code,
        "error_message": outcome.error_message,
        "paths_written": list(outcome.paths_written),
        "record_after": json.loads(working.canonical_json()),
    }
    _emit(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), args.output)
    return 0 if outcome.status in ("applied", "skipped") else 1


def _cmd_witnesses(args: argparse.Namespace) -> int:
    corpus = witness_corpus()
    payload = {
        "attribution": ATTRIBUTION,
        "count": len(corpus),
        "witnesses": [
            {"witness_id": r.witness_id, "signal": r.signal,
             "digest": r.digest(), "record": json.loads(r.canonical_json())}
            for r in corpus
        ],
    }
    _emit(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), args.output)
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.format == "json":
        payload = {
            "attribution": ATTRIBUTION,
            "rules": [
                {"rule_id": r.rule_id, "severity": r.severity, "cwe": r.cwe,
                 "title": r.title, "remediation": r.remediation, "evidence": r.evidence}
                for r in RULES.values()
            ],
        }
        _emit(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False), args.output)
        return 0
    lines = [f"{ATTRIBUTION}", "", "RULE CATALOG", ""]
    for rule in RULES.values():
        lines.append(f"{rule.rule_id:<30} {rule.severity:<8} {rule.cwe:<8} {rule.title}")
    _emit("\n".join(lines), args.output)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            return _cmd_audit(args)
        if args.command == "explain":
            return _cmd_explain(args)
        if args.command == "witnesses":
            return _cmd_witnesses(args)
        if args.command == "rules":
            return _cmd_rules(args)
    except (OSError, ValueError, OttlError) as exc:
        sys.stderr.write(f"{PRODUCT}: error: {exc}\n{_EPILOG}\n")
        return 2
    return 2
