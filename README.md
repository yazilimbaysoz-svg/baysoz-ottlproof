<!-- Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>; SPDX-License-Identifier: MIT -->
# baysoz-ottlproof

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-ottlproof/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-ottlproof/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-purple.svg)](https://sarifweb.azurewebsites.net/)
[![Baysöz Labs](https://img.shields.io/badge/by-Bays%C3%B6z%20Labs-black.svg)](mailto:baysozlabs@proton.me)

**Offline OpenTelemetry Transformation Language (OTTL) statement-conformance,
redaction-bypass, cardinality-risk and error-mode adversarial-witness oracle with
deterministic text, JSON and SARIF 2.1.0 CI gates.**

Maintained by **Baysöz Labs <baysozlabs@proton.me>**.

## Why it exists

OTTL is the imperative mutation language behind the `transform`, `filter`,
`redaction`, `routing` and `tailsampling` OpenTelemetry Collector processors.
Under `error_mode: ignore`, a broken or incomplete redaction statement produces
no observable error while sensitive telemetry is exported. In 2026 upstream
issues documented unobservable `error_mode` failures, quadratic/stack-overflow
condition parsing, base64 `bytesValue` redaction blind spots, unredacted span
links, Unicode key normalization gaps and demand for an offline dry-run CLI.
`baysoz-ottlproof` executes collector configs against 26 deterministic hostile
OTLP witnesses and fails CI before those defects reach production.

## Install

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run baysoz-ottlproof --version
```

Requires Python 3.13+. Zero third-party runtime dependencies, zero network
access at audit time, zero background services, zero local LLMs.

## Architecture

```text
Collector YAML → yamlsubset → config ─┐
                                      ├→ evaluator ⇄ functions (40 OTTL ops)
Adversarial witnesses (26 records) ───┘        │
                                      redaction classifier (secret/PII)
                                               │
                                  audit engine → text | JSON | SARIF 2.1.0
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Real CLI output

### Vulnerable config — CI gate fails

```text
$ baysoz-ottlproof audit --config examples/vulnerable.yaml --format text
baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Config: examples/vulnerable.yaml

Witnesses: 25 evaluated, 2 dropped | Statements: 3 applied, 83 skipped, 44 errored | Sensitive slots: 31 before, 29 after

FINDINGS: 117 (critical=48, high=66, medium=3, low=0)

[CRITICAL] OTTL-FILTER-FAILOPEN @ examples/vulnerable.yaml:17:14 (witness=log-api-key-prefix)
  filter 'filter/failopen' condition failed (OTTL-PATH: path segment 'http.request.method' not found); record forwarded unfiltered
  fix: Make filter conditions total with IsMap/IsString guards and error_mode: propagate.
... (113 further findings; full machine-readable report via --format json or --format sarif)

Attribution: baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
exit status: 1
```

### Hardened config — CI gate passes

```text
$ baysoz-ottlproof audit --config examples/hardened.yaml --format text
baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Config: examples/hardened.yaml

Witnesses: 26 evaluated, 0 dropped | Statements: 98 applied, 0 skipped, 0 errored | Sensitive slots: 31 before, 0 after

PASS: zero findings across all adversarial witnesses.
Attribution: baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
exit status: 0
```

### Statement debugger

```text
$ baysoz-ottlproof explain --statement 'set(attributes["safe"], true) where attributes["http.request.method"] == "GET"'
{
  "attribution": "baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>",
  "context": "log",
  "error_code": null,
  "error_message": null,
  "paths_written": [
    "attributes.safe"
  ],
  "record_after": {
    "attributes": {
      "http.request.method": "GET",
      "safe": true
    },
    "body": "sample",
    "links": [],
    "resource": {
      "service.name": "demo"
    },
    "severity_number": 0,
    "severity_text": "",
    "signal": "logs",
    "span_id": "",
    "span_name": "",
    "trace_id": "",
    "witness_id": "explain"
  },
  "statement": "set(attributes[\"safe\"], true) where attributes[\"http.request.method\"] == \"GET\"",
  "status": "applied"
}
```

## CLI reference

| Command | Purpose |
| --- | --- |
| `baysoz-ottlproof audit --config FILE` | Run full adversarial audit (`--format text\|json\|sarif`, `--fail-on`, `--output`, `--witnesses`) |
| `baysoz-ottlproof explain --statement STR` | Parse and evaluate one OTTL statement on a JSON record |
| `baysoz-ottlproof witnesses` | Emit the deterministic 26-record adversarial corpus |
| `baysoz-ottlproof rules` | List 24 CWE-mapped rules and remediations |

## Security

Report vulnerabilities privately to **Baysöz Labs <baysozlabs@proton.me>**.
See [SECURITY.md](SECURITY.md). Reports never echo raw secrets: only masked
evidence and truncated SHA-256 digests are emitted.

## License

MIT — Copyright (c) 2026 **Baysöz Labs <baysozlabs@proton.me>**. See [LICENSE](LICENSE).

---
Baysöz Labs <baysozlabs@proton.me>
