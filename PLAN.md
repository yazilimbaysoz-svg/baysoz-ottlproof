# Plan — baysoz-ottlproof

## Phase 1 — discovery
- [x] Survey existing repositories and confirm no OTTL analyzer exists.
- [x] Confirm the gap with GitHub search and collector documentation.
- [x] Define the product: offline OTTL conformance oracle with SARIF gates.

## Phase 2 — implementation
- [x] Lexer, parser, AST, and Go string semantics.
- [x] Signal-context schemas, enums, read-only fields, and path resolution.
- [x] Function registry with typed parameters and context restrictions.
- [x] Analyzer with 21 rules and deterministic diagnostics.
- [x] Text, JSON, and SARIF 2.1.0 renderers.
- [x] CLI with files, collector YAML, stdin, `--statements`, filters, and exit codes.

## Phase 3 — hardening
- [x] Test suite for every module and every rule.
- [x] Clean and adversarial fixtures.
- [x] Determinism tests for analysis and reports.
- [x] Per-statement cache isolation to prevent object-id reuse bugs.
- [x] Automatic test collection with warnings treated as errors.

## Phase 4 — verification
- [x] `uv run pytest`
- [x] `ruff check --select E,F,W,S,B`
- [x] `semgrep --config p/default --error`
- [x] Live adversarial CLI run including a runtime-generated secret.
- [x] Attribution and version banner checks.

## Phase 5 — publication
- [x] Write README, market research, architecture, security, and changelog.
- [x] Add CI workflow and example collector configuration.
- [ ] Create the public repository and push.
- [ ] Record the factory result JSON.
