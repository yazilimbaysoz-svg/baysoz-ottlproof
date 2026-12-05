# Architecture — baysoz-ottlproof

The tool is a single-pass, offline static analyzer. It never executes OTTL and
never contacts the network.

```
source text / collector YAML
        │
        ▼
config.py ── split_statements / extract_collector_statements
        │        (balanced-bracket aware, malformed fragments isolated)
        ▼
lexer.py ── tokens with Go-style string semantics
        ▼
parser.py ── precedence-climbing AST (calls, paths, lambdas, where clause)
        ▼
contexts.py ── path resolution + signal-context schema + enum catalogue
        │
registry.py ── function signatures, parameter types, RE2 flags
        │
        ▼
analyzer.py ── inference + 21 rules + deterministic diagnostics
        ▼
report.py ── text / JSON / SARIF 2.1.0
        ▼
cli.py ── file, YAML, stdin, --statements, severity gating, exit codes
```

## Modules

| Module | Responsibility |
| --- | --- |
| `config.py` | Splits OTTL text into statements while respecting strings, comments, and balanced brackets. Extracts `statements:` list scalars from collector YAML using a deliberately narrow, allocation-only parser. |
| `lexer.py` | Tokenizes identifiers, numbers, strings (Go escapes, raw strings, byte literals), operators, and comments with line/column tracking. |
| `parser.py` | Recursive-descent/precedence-climbing parser producing immutable AST nodes. Rejects malformed input with a source location. |
| `contexts.py` | Schema for every signal context, auxiliary-root rules, enum groups and symbols, read-only fields, relative-path hints, and path resolution. |
| `registry.py` | Declarative signatures for the OTTL function set, including parameter types, setters, regex parameters, enum parameters, list element types, and valid contexts. |
| `analyzer.py` | Infers types with per-statement memoization, performs assignment checks, validates calls, checks enum symbols and RE2 compatibility, scans for secrets, detects duplicate targets, and builds stable diagnostics. |
| `rules.py` | Single source of truth for rule codes, slugs, titles, descriptions, help text, and severities. |
| `report.py` | Renders the immutable `AnalysisResult` as human text, machine JSON, or SARIF 2.1.0 with taxonomy and locations. |
| `cli.py` | Argument parsing, input collection, filtering by severity, output routing, and exit-code policy. |

## Correctness invariants

1. **Per-statement isolation.** AST nodes are short-lived; memo and path caches are
   cleared before each statement so Python object-id reuse can never leak a type
   from a previous statement.
2. **Deterministic ordering.** Diagnostics sort by `(uri, line, col, rule, message)`.
   JSON and SARIF are byte-for-byte stable.
3. **Conservative typing.** `ANY` is accepted everywhere. An unknown type never
   produces a speculative finding.
4. **No secret echo.** The secret rule reports the pattern class and location but
   never reproduces the matched value.
5. **Input safety.** Files are read as UTF-8 text; the analyzer never writes to the
   analyzed paths. Output is written only to an explicit `--output` target.
6. **No hidden state.** The library exposes pure `analyze_text`, `analyze_sources`,
   and `render_*` functions. The CLI is a thin wrapper.

## Signal-context model

Each statement is resolved in one primary context. Paths rooted at
`resource`, `scope`, and the context's documented auxiliary roots are allowed. If
a statement mixes signal roots that cannot coexist (for example `log` with `span`),
the analyzer selects the first signal context and reports `OTTL016`. Relative field
hints such as `body`, `status`, `value_double`, and `type` are used when no explicit
signal root appears.

## Rule catalogue

| Code | Severity | Slug |
| --- | --- | --- |
| OTTL001 | error | unknown-function |
| OTTL002 | error | arity-mismatch |
| OTTL003 | error | argument-error |
| OTTL004 | error | type-mismatch |
| OTTL005 | error | target-not-writable |
| OTTL006 | error | unknown-path |
| OTTL007 | error | read-only-target |
| OTTL008 | error | invalid-enum |
| OTTL009 | error | invalid-regex |
| OTTL010 | error | invalid-math |
| OTTL011 | error | divide-by-zero |
| OTTL012 | error | invalid-operand |
| OTTL013 | error | condition-not-boolean |
| OTTL014 | error | hardcoded-secret |
| OTTL015 | error | context-restriction |
| OTTL016 | error | context-conflict |
| OTTL017 | warning | constant-condition |
| OTTL018 | error | invalid-enum-value |
| OTTL019 | error | re2-incompatible-regex |
| OTTL020 | warning | duplicate-target |
| OTTL021 | error | syntax-error |

## Extension points

- Add a rule: declare it in `rules.py`, emit it from `analyzer.py`, add a trigger to
  `tests/test_integration.py`.
- Add a function: append a `FuncSpec` in `registry.py`.
- Add a context or field: extend `contexts.py`; `AUX_ROOTS` controls conflict
  detection.
- Add an output format: extend `render` in `report.py` and the CLI choices.
