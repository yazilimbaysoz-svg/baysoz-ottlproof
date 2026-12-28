<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# Security Policy — baysoz-ottlproof

**Attribution: Baysöz Labs <baysozlabs@proton.me>**

## Reporting

Report vulnerabilities privately to **Baysöz Labs <baysozlabs@proton.me>**. Do
not open public issues for exploitable findings. We acknowledge reports within
72 hours and aim to ship a fix within 14 days.

## Threat model

`baysoz-ottlproof` runs offline in CI over untrusted collector YAML and
production-derived OTLP JSON. Defenses:

- **No arbitrary evaluation.** YAML anchors, aliases and tags are rejected;
  OTTL statements go through a bounded lexer/parser and an explicit function
  registry. No `eval`, `exec`, `pickle`, subprocesses or network calls.
- **Bounded resource consumption.** Hard limits on nesting depth, AST depth,
  token count, source length, string length, decode size and map flatten size.
  Nested-quantifier regexes are rejected as `OTTL-REGEX-RISK`.
- **No secret disclosure in reports.** Detected values are replaced by short
  masked prefixes and truncated SHA-256 digests. Raw secrets never appear in
  text, JSON or SARIF output.
- **Deterministic fingerprints.** Findings use SHA-256 partial fingerprints
  over rule, statement, witness and detail so SARIF diffing is stable.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Hardening recommendations for users

- Prefer explicit `keep_keys` allowlists over denylist regexes for sensitive data.
- Enable `redact_all_types: true` when ingesting `bytesValue` payloads.
- Use `error_mode: propagate` in staging to expose hidden statement failures.
- Guard optional attribute paths with `IsMap`/`IsString` conditions.

---
Baysöz Labs <baysozlabs@proton.me>
