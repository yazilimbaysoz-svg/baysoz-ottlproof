# baysoz-ottlproof

**Offline OTTL static type, context and safety conformance oracle with deterministic
SARIF CI gates.**

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-ottlproof/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-ottlproof/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.13%2B-3776AB)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen)](pyproject.toml)

Baysöz Labs <baysozlabs@proton.me>

---

OTTL (OpenTelemetry Transformation Language) powers the Collector `transform` and
`filter` processors. Collector configs are normally validated at runtime, so a typo,
a wrong argument type, an unknown path, or a context mix such as
`set(log.body, span.name)` fails only after deployment — sometimes silently dropping
telemetry.

`baysoz-ottlproof` parses OTTL without executing it, resolves paths against the
schema for each signal context, applies 21 conformance and safety rules, and emits
deterministic text, JSON, or SARIF 2.1.0. It is dependency-free and fully offline.

## Why this tool

- **Offline and zero-dependency** — Python 3.13 standard library only; safe for
  air-gapped CI and distroless images.
- **Conformance, not execution** — no collector binary, no sample telemetry, no
  network.
- **Deterministic** — stable ordering and byte-identical reports for the same input,
  which makes golden-file and diff-based gates practical.
- **Safety in the same pass** — hard-coded secrets, RE2-incompatible regexes, enum
  misuse, and context conflicts are reported alongside type errors.
- **Collector-aware** — reads OTTL files or extracts `processors.*.statements` from
  real collector YAML without a YAML library.
- **SARIF-native** — drop the report into GitHub code scanning or any SARIF viewer.

## Install

Python 3.13 or newer is required. The package is distributed from source; it has no
runtime dependencies.

Install directly from GitHub:

```bash
pip install "git+https://github.com/yazilimbaysoz-svg/baysoz-ottlproof.git"
```

From a checkout:

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e .
```

Or run without installing:

```bash
python -m baysoz_ottlproof --version
```

## Quick start

```bash
baysoz-ottlproof examples/collector-transform.yaml
baysoz-ottlproof tests/fixtures/clean.ottl
baysoz-ottlproof examples/risky.ottl
```

Clean input:

```text
$ baysoz-ottlproof tests/fixtures/clean.ottl
baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Analyzed 10 statement(s) across 1 file(s): 0 error(s), 0 warning(s), 0 note(s)

PASS: no OTTL conformance findings.
```

Risky input (truncated):

```text
$ baysoz-ottlproof examples/risky.ottl
baysoz-ottlproof 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
Analyzed 4 statement(s) across 1 file(s): 5 error(s), 0 warning(s), 0 note(s)

examples/risky.ottl:2:15: error [OTTL006] Path is not valid in the selected context
  path root 'span' is a span context and cannot be used from the log context
  2 | set(log.body, span.name)
                    ^^^^^^^^^
  help: Use a documented path for the active context (log, span, metric, datapoint, ...).

examples/risky.ottl:4:61: error [OTTL019] Regex uses RE2-incompatible syntax
  regular expression uses RE2-incompatible lookbehind
  4 | set(log.attributes["path"], IsMatch(log.attributes["path"], "(?<=admin)/"))
                                                                  ^^^^^^^^^^^^^
  help: Rewrite the expression using RE2 constructs or pre-filter with a converter.
```

## CLI

```text
baysoz-ottlproof [PATH ...] [options]

  PATH                        OTTL text or collector YAML (use - for stdin)
  --context {auto,log,span,spanevent,metric,datapoint,profile}
                              signal context used to resolve paths (default: auto)
  --format {text,json,sarif}  output format (default: text)
  --output FILE               write the report to FILE
  --statements OTTL           analyze a statement from the command line (repeatable)
  --min-severity {note,warning,error}
                              minimum severity included in the report
  --fail-on {none,note,warning,error}
                              exit non-zero at this severity (default: error)
  --list-rules                print the rule catalogue and exit
  --version                   print version and attribution
```

Exit codes: `0` no findings at or above `--fail-on`, `1` findings, `2` usage or IO
error.

Examples:

```bash
# Analyze a statement without a file
baysoz-ottlproof --statements 'set(span.kind, "server")'

# Auto-detect context from paths
baysoz-ottlproof --statements 'set(datapoint.attributes["unit"], metric.unit)'

# Machine-readable CI output
baysoz-ottlproof config.yaml --format sarif --output ottl.sarif

# Fail on warnings too
baysoz-ottlproof config.yaml --fail-on warning

# Read from stdin in a pipeline
cat statements.ottl | baysoz-ottlproof -
```

## Rules

| Code | Severity | Meaning |
| --- | --- | --- |
| OTTL001 | error | Unknown OTTL function |
| OTTL002 | error | Wrong number of function arguments |
| OTTL003 | error | Invalid function argument list |
| OTTL004 | error | Argument or assignment type mismatch |
| OTTL005 | error | Editor target is not writable |
| OTTL006 | error | Path is unknown in the selected context |
| OTTL007 | error | Path is read-only |
| OTTL008 | error | Invalid enum symbol for field |
| OTTL009 | error | Invalid regular expression |
| OTTL010 | error | Invalid math expression |
| OTTL011 | error | Literal division by zero |
| OTTL012 | error | Invalid operand for operator |
| OTTL013 | error | Where clause is not boolean |
| OTTL014 | error | Hard-coded secret in a string literal |
| OTTL015 | error | Function is not valid in this context |
| OTTL016 | error | Multiple signal contexts in one statement |
| OTTL017 | warning | Constant where clause |
| OTTL018 | error | Invalid enum parameter value |
| OTTL019 | error | RE2-incompatible regular expression |
| OTTL020 | warning | Target assigned more than once |
| OTTL021 | error | OTTL syntax error |

Print the catalogue with descriptions and help text:

```bash
baysoz-ottlproof --list-rules
```

## Library use

```python
from baysoz_ottlproof.analyzer import analyze_text
from baysoz_ottlproof.report import render_json, render_sarif

result = analyze_text(
    'set(span.kind, "server")\nset(log.body, span.name)\n',
    uri="pipeline.ottl",
)
for diagnostic in result.diagnostics:
    print(diagnostic.rule, diagnostic.line, diagnostic.message)

payload = render_sarif(result)
```

`analyze_text`, `analyze_sources`, and the `render_*` functions are pure and
deterministic. `Source` accepts pre-split statements, so callers can reuse
`config.split_statements` or `config.extract_collector_statements`.

## CI integration

GitHub Actions:

```yaml
- name: OTTL conformance
  run: |
    pip install "git+https://github.com/yazilimbaysoz-svg/baysoz-ottlproof.git"
    baysoz-ottlproof otel-config.yaml --format sarif --output ottl.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: ottl.sarif
  permissions:
    security-events: write
```

## Architecture

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the pipeline, the context
model, and extension points. Market context is in
[docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Development

```bash
uv venv
uv pip install -e . pytest
uv run pytest
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

The test suite includes a dedicated trigger for every rule, clean and adversarial
fixtures, determinism checks, and CLI coverage including stdin and exit codes.

## Security

See [SECURITY.md](SECURITY.md). The analyzer never executes OTTL, never makes
network calls, and never echoes secret values in reports. Report vulnerabilities to
**baysozlabs@proton.me**.

## License

MIT © 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).
