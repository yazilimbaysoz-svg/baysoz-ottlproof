<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# Changelog — baysoz-ottlproof

**Attribution: Baysöz Labs <baysozlabs@proton.me>**

All notable changes are documented here. Versions follow Semantic Versioning.

## [1.0.0] — 2026-12-28

### Added
- Bounded OTTL lexer, recursive-descent parser and frozen AST with line/column spans.
- 40 deterministic OTTL editors and converters with strict arity and type checks.
- Context-scoped `TelemetryRecord` evaluator modeling `ignore`, `silent` and
  `propagate` `error_mode` behavior.
- Safe declarative YAML subset loader and OpenTelemetry Collector config extractor
  for `transform`, `filter`, `redaction` and `service.pipelines`.
- Secret/PII classifier covering nested maps, free-text bodies, JSON-in-body,
  base64 `bytesValue`, unicode confusables and span link attributes.
- 26 deterministic adversarial OTLP witnesses and 24 CWE-mapped rules.
- `audit`, `explain`, `witnesses` and `rules` CLI commands with text, JSON and
  SARIF 2.1.0 output, stable fingerprints and `--fail-on` severity gates.
- Vulnerable and hardened reference collector configs, pytest suite and CI workflow.

---
Baysöz Labs <baysozlabs@proton.me>
