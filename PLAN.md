<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# Plan — baysoz-ottlproof

**Attribution: Baysöz Labs <baysozlabs@proton.me>**

## Phase 1 — Ecosystem grounding
- Mine `existing-repos.json`, live `gh search repos` and `gh search issues` for
  high-star observability projects and unresolved 2026 pain points.
- Select OTTL statement execution as a genuinely needed, non-redundant gap.

## Phase 2 — Deterministic OTTL engine
- Safe YAML subset loader, bounded lexer/parser and frozen AST.
- 40 real OTTL editors/converters with strict arity, type and regex validation.
- Context-scoped path resolution and `error_mode` propagation over OTLP-shaped
  `TelemetryRecord` objects.

## Phase 3 — Adversarial witness oracle
- 26 deterministic hostile records: header case variants, unicode confusables,
  nested maps, JSON-in-body, base64 `bytesValue`, span link attributes, SQL
  credentials, high-cardinality URLs/UUIDs/user agents and missing-path probes.
- Secret/PII classifier with NFKC + confusable folding and safe masking.
- 24 deterministic rules mapped to CWE and upstream issue evidence.

## Phase 4 — CI enforcement
- text, JSON and SARIF 2.1.0 emitters with stable partial fingerprints.
- `--fail-on` severity gate, `explain` debugger, `witnesses` and `rules` commands.
- Vulnerable and hardened reference configs plus pytest suite covering parser,
  evaluator, redaction, SARIF schema, determinism and attribution.

## Phase 5 — Quality gates and release
- `uv venv && uv pip install -e . && uv pip install pytest && uv run pytest -q`
- `ruff check --select E,F,W,S,B .`
- `semgrep --config p/default --error .`
- Supreme Grand Jury Tribunal: live adversarial execution against real hostile
  configs and custom witnesses; unanimous pass required before publication.
- Public release under `yazilimbaysoz-svg` with MIT license.

---
Baysöz Labs <baysozlabs@proton.me>
