# Security policy — baysoz-ottlproof

Baysöz Labs <baysozlabs@proton.me>

## Supported versions

Only the latest 1.x release receives security fixes.

## Reporting a vulnerability

Email **baysozlabs@proton.me** with a description, a minimal reproducer, and the
affected version. Do not open a public issue for an unfixed vulnerability. Expect
an acknowledgement within seven days.

## Threat model

`baysoz-ottlproof` is an offline static analyzer. It reads text and emits a report.
It does not execute OTTL, evaluate telemetry, load plugins, or make network calls.

- **Input files** are treated as untrusted text. Reading is UTF-8 and bounded by
  the caller. The analyzer never writes to an input path.
- **Output** goes to stdout unless `--output FILE` is given; the target is chosen by
  the operator.
- **Regular expressions** from analyzed input are passed to Python's `re.compile`
  only for syntax validation, after RE2-incompatibility checks. No input-derived
  pattern is used to scan untrusted data.
- **Secrets**: the hard-coded-secret rule reports a pattern class and location but
  never reproduces the matched value, so SARIF and logs do not become a secret
  disclosure channel.
- **Dependencies**: none at runtime. The build uses hatchling; CI additionally uses
  pytest, ruff, and semgrep.
- **Determinism** is a security property for CI gates: identical input yields
  identical output, preventing a gate from being bypassed by ordering changes.

## Out of scope

- Semantic evaluation of OTTL against real telemetry.
- Runtime collector behavior.
- Policy decisions about which findings an organization should ignore. Use
  `--min-severity`, `--fail-on`, and SARIF suppressions for that.
