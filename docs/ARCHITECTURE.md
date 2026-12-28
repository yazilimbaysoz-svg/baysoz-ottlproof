<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# Architecture — baysoz-ottlproof

**Attribution: Baysöz Labs <baysozlabs@proton.me>**

## Pipeline overview

```text
Collector YAML ──▶ yamlsubset ──▶ config ──▶ parser/lexer ──▶ rules
                                     │             │
Adversarial corpus (26 OTLP records) ─┴──▶ evaluator ◀── functions (40 real OTTL ops)
                                             │
                                        redaction (secret/PII classifier)
                                             │
                                   audit engine (findings, stats)
                                             │
                        text  |  JSON  |  SARIF 2.1.0  ──▶ --fail-on CI gate
```

## Module responsibilities

| Module | Responsibility |
| --- | --- |
| `attribution.py` | Vendor, contact, version and SARIF schema constants |
| `yamlsubset.py` | Safe YAML subset loader; forbids anchors, aliases, tags and duplicate keys |
| `errors.py` | `OttlError` and hard resource bounds (`MAX_PAREN_DEPTH=24`, `MAX_AST_DEPTH=48`, `MAX_TOKENS=4096`) |
| `lexer.py` | OTTL tokenizer with exact line/column spans, string escapes and nesting guard |
| `ast_nodes.py` | Frozen AST dataclasses (`Literal`, `PathExpr`, `CallExpr`, `BinaryExpr`, `Statement`) |
| `parser.py` | Recursive-descent parser for OTTL statements, `where` clauses and conditions |
| `functions.py` | 40 real OTTL editors/converters with arity, type and regex checks |
| `evaluator.py` | `TelemetryRecord`, context-scoped path resolution and `error_mode` semantics |
| `config.py` | Extraction of `transform`, `filter`, `redaction` blocks and `service.pipelines` wiring |
| `redaction.py` | Secret/PII detection across nested maps, free text, JSON, base64 `bytesValue`, unicode confusables |
| `witnesses.py` | 26 deterministic hostile records spanning logs, traces and metrics |
| `rules.py` | 24 catalog rules with severity, CWE, remediation and upstream issue evidence |
| `audit.py` | Full simulation, bypass/drift/coverage analysis, deterministic sorting, SARIF emission |
| `cli.py` | `audit`, `explain`, `witnesses`, `rules` subcommands with `--version` attribution |

## Execution semantics

1. **Configuration intake.** `yamlsubset.loads` parses only declarative YAML.
   Anchors, aliases and custom tags are rejected to prevent indirect config
   shadowing from evading static review. `config.load_config` resolves processor
   names (`transform/foo` → `transform`) and validates pipeline references.
2. **Static pass.** Every statement and condition is parsed. Lexer/parser errors
   (`OTTL-DEPTH`, `OTTL-SYNTAX`, `OTTL-FUNCTION-CASE`, `OTTL-COMPLEXITY`) are
   surfaced before any witness is executed. Path roots are checked against the
   declared context and signal. High-cardinality writes and destructive key
   patterns are flagged statically.
3. **Adversarial simulation.** Each witness is deep-cloned and threaded through
   its signal's ordered processor chain:
   - `transform`: block `conditions` (AND) gate statement execution; each
     statement is evaluated under its `error_mode` (`ignore`, `silent`,
     `propagate`).
   - `filter`: false conditions drop the record; a condition error under
     `ignore` is a fail-open (`OTTL-FILTER-FAILOPEN`).
   - `redaction`: modeled `blocked_values` coverage; `redact_all_types: false`
     leaves base64 `bytesValue` untouched and span links are never redacted,
     matching upstream 2026 behavior.
4. **Diff oracle.** `redaction.scan_record` runs on the pre- and post-pipeline
   record. Any surviving or newly introduced sensitive slot yields
   `OTTL-REDACTION-BYPASS` plus targeted diagnostics for base64, span-link and
   unicode-confusable encodings. Reports contain only masked evidence and
   truncated SHA-256 digests, never raw secrets.
5. **Deterministic output.** Findings are sorted by descending severity, rule ID,
   witness ID, location and fingerprint. No timestamps, random IDs or wall-clock
   values enter the output.

## Limits and non-goals

- Not a full Go OTTL runtime; unsupported functions are reported explicitly
  (`OTTL-FUNCTION`) instead of being silently stubbed.
- No network calls, no collector binary execution, no local LLMs.
- YAML support covers the standard OpenTelemetry Collector declarative subset;
  exotic YAML features are intentionally rejected.
- Go/re2 and Python `re` differ on a small set of regex features; the oracle
  flags nested-quantifier backtracking risk conservatively.

---
Baysöz Labs <baysozlabs@proton.me>
