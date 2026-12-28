# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic rule catalog for Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SARIF_LEVEL = {
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: str
    cwe: str
    title: str
    remediation: str
    evidence: str


_RULES: tuple[Rule, ...] = (
    Rule(
        "OTTL-REDACTION-BYPASS",
        "critical",
        "CWE-532",
        "Sensitive attribute or body slot survives telemetry transformation",
        "Add an OTTL statement that neutralizes every detected path, including case and header "
        "variants, nested maps and encoded bodies; re-run audit.",
        "open-telemetry/opentelemetry-collector-contrib issues on redaction coverage and error observability (2026)",
    ),
    Rule(
        "OTTL-REDACTION-BYTES-BASE64",
        "high",
        "CWE-532",
        "Base64 bytesValue secrets are invisible to string-only redaction",
        "Enable redact_all_types or decode bytesValue via OTTL before applying regex redaction.",
        "[processor/redaction] Scan bytesValue attributes and log bodies as decoded text (2026-12-01)",
    ),
    Rule(
        "OTTL-REDACTION-LINKS",
        "high",
        "CWE-532",
        "Span link attributes are not covered by the redaction stage",
        "Apply link-aware statements or a redaction distribution covering span link attributes.",
        "[processor/redaction] Span link attributes are not redacted (2026-11-19)",
    ),
    Rule(
        "OTTL-REDACTION-UNICODE",
        "high",
        "CWE-182",
        "Unicode confusable or non-normalized key bypasses key-based redaction",
        "Normalize keys with Unicode NFKC/case folding before matching sensitive attribute names.",
        "[pkg/ottl] Add a converter for Unicode normalization and case folding (2026-11-27)",
    ),
    Rule(
        "OTTL-REDACTION-COVERAGE",
        "high",
        "CWE-532",
        "Signal pipeline has no OTTL redaction or transform stage",
        "Attach a transform or redaction processor to the signal pipeline before export.",
        "mctl-gitops spike on using stable OTTL to filter, redact and cut telemetry cost (2026-10-28)",
    ),
    Rule(
        "OTTL-IGNORE-UNOBSERVABLE",
        "medium",
        "CWE-390",
        "OTTL statement error silently swallowed by error_mode: ignore",
        "Guard paths with IsMap/IsString checks or propagate errors to a CI-detectable telemetry signal.",
        "[pkg/ottl] Statement and condition failures with error_mode: ignore are not observable (2026-10-19)",
    ),
    Rule(
        "OTTL-SILENT-ERROR",
        "high",
        "CWE-390",
        "OTTL statement error suppressed by error_mode: silent",
        "Replace silent mode with explicit guards or propagate mode during staged rollout.",
        "[processor/tailsampling] Change default error_mode to ignore (2026-05-15)",
    ),
    Rule(
        "OTTL-PROPAGATE-ABORT",
        "critical",
        "CWE-755",
        "OTTL error propagation aborts pipeline processing for matching records",
        "Ensure every statement path is guarded before enabling propagate mode.",
        "OpenTelemetry Collector OTTL error_mode contract",
    ),
    Rule(
        "OTTL-CONDITION-FALLTHROUGH",
        "high",
        "CWE-284",
        "Condition evaluation error causes a protective statement to be skipped",
        "Use IsMap/IsString guards in conditions and test against missing-path witnesses.",
        "[pkg/ottl] setting higher contexts in OTTL can result in unexpected transformations",
    ),
    Rule(
        "OTTL-FILTER-FAILOPEN",
        "critical",
        "CWE-636",
        "Filter condition error allows unfiltered record to pass downstream",
        "Make filter conditions total with IsMap/IsString guards and error_mode: propagate.",
        "[processor/tailsampling] Change default error_mode to ignore (2026-05-15)",
    ),
    Rule(
        "OTTL-CARDINALITY",
        "high",
        "CWE-400",
        "High-cardinality value written into a resource or attribute path",
        "Avoid writing raw URLs, user IDs, UUIDs, JWTs, user agents or unbounded text into "
        "telemetry attributes; hash or truncate with a bounded key set.",
        "[processor/cardinalityguardian] Add observe mode that reports high-cardinality labels (2026-10-13)",
    ),
    Rule(
        "OTTL-CARDINALITY-EXPANSION",
        "medium",
        "CWE-400",
        "Statement expands attribute key count with unbounded dynamic keys",
        "Bound flatten depth and enumerate an explicit keep_keys allowlist.",
        "[pkg/ottl] Add optional collision handling to MapKeys (2026-12-10)",
    ),
    Rule(
        "OTTL-CONTEXT",
        "high",
        "CWE-670",
        "OTTL path root is invalid for the configured statement context",
        "Match condition and statement paths to the declared context (log, span, metric, datapoint, resource).",
        "[processor/transform] custom functions does not work in global conditions (2026-12-17)",
    ),
    Rule(
        "OTTL-DEPTH",
        "high",
        "CWE-674",
        "Deeply nested condition or expression risks quadratic parse time or stack overflow",
        "Flatten nested parentheses into short named conditions or boolean chains.",
        "[pkg/ottl] Parsing a condition with nested parentheses takes quadratic time (2026-11-13)",
    ),
    Rule(
        "OTTL-COMPLEXITY",
        "medium",
        "CWE-400",
        "Statement exceeds deterministic size or token budget",
        "Split oversized statements into smaller ordered transform statements.",
        "Processor Config Validation and Dry-Run CLI issue (2026-10-01)",
    ),
    Rule(
        "OTTL-FUNCTION",
        "high",
        "CWE-754",
        "Unknown or unsupported OTTL function name",
        "Use a function available in the target collector distribution and verify with audit --format text.",
        "open-telemetry/opentelemetry-collector-contrib pkg/ottl function registry",
    ),
    Rule(
        "OTTL-FUNCTION-CASE",
        "high",
        "CWE-178",
        "OTTL function name has incorrect casing",
        "Editors are lowercase (set, delete_key); converters are UpperCamelCase (ToLowerCase, Sha256).",
        "open-telemetry/opentelemetry-collector-contrib pkg/ottl naming convention",
    ),
    Rule(
        "OTTL-ARITY",
        "high",
        "CWE-754",
        "OTTL function called with wrong number of arguments",
        "Correct the argument count to match the function signature.",
        "open-telemetry/opentelemetry-collector-contrib pkg/ottl function signatures",
    ),
    Rule(
        "OTTL-SYNTAX",
        "high",
        "CWE-754",
        "OTTL statement or condition fails to parse",
        "Fix the reported syntax error and trailing comma usage.",
        "[OTTL] Add support for trailing comma (2026-12-07)",
    ),
    Rule(
        "OTTL-CONFIG",
        "high",
        "CWE-16",
        "Collector configuration is outside the safe declarative subset",
        "Remove YAML anchors, tags, duplicate keys or invalid processor references.",
        "OpenTelemetry Collector configuration validation issue (2026-10-01)",
    ),
    Rule(
        "OTTL-PATH",
        "medium",
        "CWE-754",
        "Invalid path syntax or missing editor target",
        "Quote attribute keys with brackets and guard optional paths before delete_key.",
        "OpenTelemetry Transformation Language path grammar",
    ),
    Rule(
        "OTTL-REGEX",
        "high",
        "CWE-754",
        "Invalid regular expression in OTTL statement",
        "Correct the regex syntax and escape backslashes appropriately in YAML.",
        "OpenTelemetry Transformation Language regex converters",
    ),
    Rule(
        "OTTL-REGEX-RISK",
        "high",
        "CWE-1333",
        "Regex contains nested quantifiers with catastrophic backtracking risk",
        "Rewrite with bounded character classes or linear-time anchors.",
        "Baysöz Labs baysoz-redosproof adversarial regex research",
    ),
    Rule(
        "OTTL-OVERBROAD-DELETE",
        "medium",
        "CWE-284",
        "Overbroad key deletion wipes unrelated telemetry attributes",
        "Use an explicit key allowlist via keep_keys or a precise sensitive-key regex.",
        "OpenTelemetry Collector transform processor footgun analysis",
    ),
)

RULES: dict[str, Rule] = {rule.rule_id: rule for rule in _RULES}


def rule_for(error_code: str) -> Rule:
    """Map a lexer, parser or evaluator diagnostic code onto a catalog rule."""
    return RULES.get(error_code, RULES["OTTL-SYNTAX"])
