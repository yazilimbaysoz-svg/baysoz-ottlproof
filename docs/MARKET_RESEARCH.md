<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# Market Research — baysoz-ottlproof

**Attribution: Baysöz Labs <baysozlabs@proton.me>**

## Executive thesis

OpenTelemetry Transformation Language (OTTL) is the de facto policy language of the
OpenTelemetry Collector: it drives `transform`, `filter`, `tailsampling`, `routing`,
`redaction` and `attributes` processors. Unlike PromQL, LogQL or CEL, OTTL executes
*imperative mutations* over live telemetry records with a configurable `error_mode`.
A malformed or under-specified OTTL statement therefore does not merely fail a query:
it silently drops a redaction, copies a secret into a new attribute, writes a
high-cardinality value into a resource attribute, or aborts a record. There is no
offline dry-run executor that binds a collector config to adversarial OTLP witnesses
and enforces deterministic SARIF 2.1.0 CI gates.

`baysoz-ottlproof` fills that gap. It is an offline, stdlib-only Python 3.13+
adversarial oracle that parses OTTL, simulates full processor chains on 26 hostile
OTLP witnesses, proves redaction/cardinality/error-mode properties, and emits
text, JSON and SARIF 2.1.0 reports.

## Live ecosystem evidence (2026-12-28)

Repository landscape mined via `gh search repos --sort stars`:

| Repository | Stars | Relevance |
| --- | ---: | --- |
| `open-telemetry/opentelemetry-collector` | 7,933 | Core collector; OTTL is its configuration execution layer |
| `open-telemetry/opentelemetry-collector-contrib` | 5,123 | Hosts `pkg/ottl`, `processor/transform`, `processor/redaction` |
| `grafana/alloy` | 3,809 | Collector distribution with programmable pipelines |
| `dash0hq/otelbin` | 591 | Visual config editor; no offline adversarial witness execution |
| `starkross/augur` | 67 | OPA/Rego static collector config linter; no OTTL record simulation |

Open issues mined via `gh search issues --repo open-telemetry/opentelemetry-collector-contrib`
and cross-ecosystem `gh search issues` demonstrate unresolved, concrete pain points:

1. **Unobservable statement failures** — `[pkg/ottl] Statement and condition failures with error_mode: ignore are not observable` (opened 2026-10-19). Under `ignore`, a broken redaction statement is indistinguishable from a successful one.
2. **Parser complexity denial of service** — `[pkg/ottl] Parsing a condition with nested parentheses takes quadratic time, and very deep nesting crashes with a fatal stack overflow` (2026-11-13). Tooling must enforce bounded nesting before CI consumes a config.
3. **Redaction blind spots** — `[processor/redaction] Scan bytesValue attributes and log bodies as decoded text (redact_all_types matches base64 today)` (2026-12-01), `[processor/redaction] Span link attributes are not redacted` (2026-11-19), `[processor/redaction] Hash secrets and personal data with a maintained rule set instead of hand-written regexes` (2026-12-06), `[processor/redaction] db_sanitizer ignores attributes for opensearch and es` (2026-10-14).
4. **Unicode and key normalization** — `[pkg/ottl] Add a converter for Unicode normalization and case folding` (2026-11-27) and `[pkg/ottl] Add optional collision handling to MapKeys` (2026-12-10). Non-normalized headers and confusable keys defeat exact-key redaction.
5. **Context and condition semantics** — `[pkg/ottl] setting higher contexts in OTTL can result in unexpected transformations`, `[processor/transform] custom functions does not work in global conditions` (2026-12-17), `[pkg/ottl] Infer context from functions when a condition or statement has no paths` (2026-12-07), `[OTTL] Add support for trailing comma` (2026-12-07).
6. **Demand for offline validation** — `Processor Config Validation and Dry-Run CLI (LLM- and CI-Friendly)` (2026-10-01), `[processor/cardinalityguardian] Add observe mode that reports high-cardinality labels with recommendations` (2026-10-13), and the multi-tenant `mctl-gitops` spike `Can stable OTTL in the OpenTelemetry Collector be used to filter, redact and cut telemetry cost in the multi-tenant observability pipeline?` (2026-10-28).
7. **`error_mode` migration risk** — `[processor/tailsampling] Change default error_mode to ignore` (2026-05-15) increases silent-failure exposure across collector distributions.

## Differentiation from adjacent Baysöz Labs tooling

The existing Baysöz Labs observability portfolio includes `baysoz-collectorcfg`
(pipeline-graph topology, security and reliability), `baysoz-celguard` (CEL
admission policies), `baysoz-logqlgate` (LogQL static conformance),
`baysoz-promqlguard` (PromQL cost and correctness), `baysoz-telemleak`
(payload secret/PII scanning) and `baysoz-cardguard` (Prometheus label risk).
None of them parse or execute OTTL statements, model `error_mode` propagation,
evaluate `where` condition fallthrough, or provide an OTTL config dry-run with
adversarial witnesses. `baysoz-ottlproof` is complementary and non-redundant.

## Why now (2026–2027)

- OTTL-related components are queued for `Stable` promotion
  (`Promote OTTL-related components to Stable`, 2025-11-26), making statement
  contracts a production CI concern rather than an experimental footnote.
- Regulated multi-tenant telemetry pipelines increasingly rely on OTTL for
  data minimization; a silent redaction failure is a reportable data exposure.
- AI-assisted config generation ("LLM- and CI-Friendly" dry-run issue) produces
  novel failure modes: wrong-case function names, wrong arity, deep nested
  conditions and trailing commas. Deterministic offline gating is the only
  reliable countermeasure.

## Design constraints

Python 3.13+, zero third-party runtime dependencies, no local LLMs, no background
services, no network access at audit time. Deterministic byte-stable reports with
masked evidence and stable partial fingerprints make the tool safe to run on
sensitive production-derived fixtures inside CI.

---
Baysöz Labs <baysozlabs@proton.me>
