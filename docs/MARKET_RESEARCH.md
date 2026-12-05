# Market research — baysoz-ottlproof

Researched 2026-12-05. Sources were GitHub repository search, the OpenTelemetry
Collector documentation, and the OTTL specification. The goal was to find a
systems-observability gap that is real, narrow enough to converge on, and not
already covered by the 77 existing Baysöz Labs repositories.

## Problem

OTTL (OpenTelemetry Transformation Language) is the configuration language inside
the Collector `transform` and `filter` processors. Collector configs are validated
at runtime, not at PR time: a typo in a function name, an argument of the wrong
type, a path that does not exist in the selected context, or a context mix such as
`set(log.body, span.name)` usually fails only after deploy. The failure mode is
silent data loss or a processor that drops the whole pipeline.

Existing tooling coverage:

| Tool | What it does | Gap |
| --- | --- | --- |
| `elastic/ottl-playground` (~25★) | Interactive browser playground for OTTL evaluation | Not a CI gate, not offline, no SARIF, no repository-level static analysis |
| `telemetrydrops/ottl-cli` (~4★) | Small OTTL execution helper | Execution-oriented, not a conformance oracle |
| `baysoz-otelgate` (existing Baysöz repo) | Collector config linting | Does not parse or type-check OTTL statements |
| Collector `--config` validation | Runtime config check | Requires the collector binary, no OTTL type model, no SARIF |

No maintained, offline, dependency-free OTTL static analyzer with deterministic
SARIF output was found. That is the gap.

## Solution

`baysoz-ottlproof` parses OTTL without executing it, infers signal context from the
paths in each statement, resolves paths against a schema for `log`, `span`,
`spanevent`, `metric`, `datapoint`, `profile`, `resource`, and `scope`, applies a
21-rule conformance catalogue, and emits text, JSON, or SARIF 2.1.0.

Differentiators:

1. **Offline and zero-dependency** — Python 3.13 standard library only. Runs in
   air-gapped CI and inside distroless build images.
2. **Conformance, not execution** — no collector, no sample telemetry, no network.
3. **Deterministic output** — stable ordering and byte-identical reports for the
   same input, which makes golden-file and diff-based CI gates practical.
4. **Safety rules in the same pass** — hard-coded secret detection, RE2
   compatibility checks (Go's regex engine rejects lookaround/backreferences),
   enum validation, and context-conflict detection.
5. **Collector YAML aware** — extracts `processors.*.statements` from real
   collector configuration without a YAML dependency.
6. **SARIF-native** — drops directly into GitHub code scanning and other SARIF
   consumers.

## Non-redundancy check

The existing portfolio contains conformance oracles for other formats and
`baysoz-otelgate` for collector pipeline wiring, but nothing that understands OTTL
semantics. This project is the missing static-analysis layer between collector YAML
linting and runtime execution.

## Success criteria

- All 21 rules have a dedicated trigger test (`test_every_rule_has_a_trigger`).
- Clean fixture has zero findings; adversarial fixture triggers every rule that can
  be represented without committing a secret literal.
- `ruff --select E,F,W,S,B`, `pytest`, and `semgrep --config p/default` are clean.
- Reports include the Baysöz Labs attribution and the contact address.
- Published as `yazilimbaysoz-svg/baysoz-ottlproof` with topics and CI.
