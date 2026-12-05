# Changelog

All notable changes to this project are documented here. The format follows
Keep a Changelog and the project adheres to Semantic Versioning.

## [1.0.0] — 2026-12-05

### Added

- Offline OTTL analyzer with lexer, parser, AST, type inference, and signal-context
  resolution for `log`, `span`, `spanevent`, `metric`, `datapoint`, `profile`,
  `resource`, and `scope`.
- 21-rule conformance catalogue covering unknown functions, arity, argument errors,
  type mismatches, non-writable targets, unknown and read-only paths, enum
  validation, regex validity and RE2 compatibility, math errors, division by zero,
  invalid operands, non-boolean conditions, hard-coded secrets, context restrictions
  and conflicts, constant conditions, invalid enum parameters, and duplicate
  targets.
- Text, JSON, and SARIF 2.1.0 reporters with deterministic ordering.
- CLI supporting OTTL text files, collector YAML, stdin, repeated `--statements`,
  `--context`, `--format`, `--output`, `--min-severity`, `--fail-on`,
  `--list-rules`, and `--version`.
- Automatic extraction of `processors.*.statements` from collector YAML without a
  YAML dependency.
- Comprehensive test suite including a trigger for every rule, clean and adversarial
  fixtures, determinism checks, and CLI coverage.
- CI workflow running tests, lint, semgrep, and a SARIF code-scanning upload.
