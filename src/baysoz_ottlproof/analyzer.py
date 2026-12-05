"""Static conformance analyzer for OTTL statements."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from . import types
from .ast import (
    Binary,
    Call,
    EnumSymbol,
    FieldAccess,
    Index,
    Lambda,
    ListLit,
    Literal,
    Loc,
    MapLit,
    Node,
    NotOp,
    Path,
    Statement,
    Unary,
    walk,
)
from .config import RawStatement, split_statements
from .contexts import (
    AUX_ROOTS,
    CONTEXTS,
    ENUM_SYMBOLS,
    RELATIVE_HINTS,
    SIGNAL_CONTEXTS,
    PathError,
    Resolved,
    resolve,
)
from .lexer import OttlSyntaxError
from .parser import parse_statement
from .registry import FuncSpec, Param, lookup
from .rules import RULES, SEVERITY_ORDER

DEFAULT_CONTEXT = "log"

_COMPARISON_OPS = frozenset({"==", "!=", "<", "<=", ">", ">="})
_ORDERING_OPS = frozenset({"<", "<=", ">", ">="})
_LOGICAL_OPS = frozenset({"and", "or"})

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("OpenAI-style key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.")),
    (
        "credential assignment",
        re.compile(
            r"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token)"
            r"\s*[:=]\s*[^\s'\"]{6,}"
        ),
    ),
)

_RE2_FORBIDDEN: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("lookahead", re.compile(r"\(\?=")),
    ("negative lookahead", re.compile(r"\(\?!")),
    ("lookbehind", re.compile(r"\(\?<[=!]")),
    ("backreference", re.compile(r"\\[1-9]")),
    ("named backreference", re.compile(r"\\k<")),
    ("atomic group", re.compile(r"\(\?>")),
    ("conditional group", re.compile(r"\(\?\(")),
    ("branch reset group", re.compile(r"\(\?\|")),
    ("comment group", re.compile(r"\(\?#")),
    ("possessive quantifier", re.compile(r"(?:[*+?]|\{\d+(?:,\d*)?\})\+")),
    ("\\C escape", re.compile(r"\\C")),
    ("\\Z anchor", re.compile(r"\\Z")),
)
_RE2_UNICODE_CLASS = re.compile(r"\\[pP]\{")


@dataclass(frozen=True)
class Diagnostic:
    rule: str
    severity: str
    message: str
    uri: str
    line: int
    col: int
    end_line: int
    end_col: int
    context: str
    statement: str
    help: str

    def sort_key(self) -> tuple:
        return (self.uri, self.line, self.col, self.rule, self.message)


@dataclass
class Source:
    uri: str
    statements: list[RawStatement]


@dataclass
class AnalysisResult:
    diagnostics: list[Diagnostic] = field(default_factory=list)
    files: int = 0
    statements: int = 0

    def counts(self) -> dict[str, int]:
        counts = {"note": 0, "warning": 0, "error": 0}
        for diag in self.diagnostics:
            counts[diag.severity] = counts.get(diag.severity, 0) + 1
        return counts

    def worst(self) -> str | None:
        worst: str | None = None
        for diag in self.diagnostics:
            if worst is None or SEVERITY_ORDER[diag.severity] > SEVERITY_ORDER[worst]:
                worst = diag.severity
        return worst


def _render(node: Node) -> str:
    if isinstance(node, Path):
        out = node.root
        for accessor in node.accessors:
            if isinstance(accessor, FieldAccess):
                out += "." + accessor.name
            else:
                out += "[" + _render(accessor.expr) + "]"
        return out
    if isinstance(node, Literal):
        return node.raw if node.type != types.STRING else repr(node.value)
    if isinstance(node, EnumSymbol):
        return node.name
    if isinstance(node, Call):
        rendered = []
        for arg in node.args:
            prefix = f"{arg.name}=" if arg.name else ""
            rendered.append(prefix + _render(arg.value))
        return f"{node.name}({', '.join(rendered)})"
    if isinstance(node, ListLit):
        return "[" + ", ".join(_render(item) for item in node.items) + "]"
    if isinstance(node, MapLit):
        return "{" + ", ".join(f"{_render(k)}: {_render(v)}" for k, v in node.pairs) + "}"
    if isinstance(node, Unary):
        return node.op + _render(node.operand)
    if isinstance(node, NotOp):
        return "not " + _render(node.operand)
    if isinstance(node, Binary):
        return f"({_render(node.left)} {node.op} {_render(node.right)})"
    if isinstance(node, Index):
        return f"{_render(node.base)}[{_render(node.index)}]"
    if isinstance(node, Lambda):
        return "lambda"
    return "<expr>"


class _Analyzer:
    def __init__(self, uri: str, requested_context: str) -> None:
        self.uri = uri
        self.requested = requested_context
        self.ctx = DEFAULT_CONTEXT if requested_context == "auto" else requested_context
        self.current_text = ""
        self.diagnostics: list[Diagnostic] = []
        self._emitted: set[tuple[str, int, int, str]] = set()
        self._memo: dict[int, str] = {}
        self._paths: dict[int, Resolved] = {}
        self._targets: dict[str, str] = {}

    # -- diagnostics -----------------------------------------------------
    def emit(
        self,
        code: str,
        message: str,
        loc: Loc,
        help_text: str | None = None,
        statement: str | None = None,
    ) -> None:
        key = (code, loc.line, loc.col, message)
        if key in self._emitted:
            return
        self._emitted.add(key)
        rule = RULES[code]
        self.diagnostics.append(
            Diagnostic(
                rule=code,
                severity=rule.severity,
                message=message,
                uri=self.uri,
                line=loc.line,
                col=loc.col,
                end_line=loc.end_line,
                end_col=loc.end_col,
                context=self.ctx,
                statement=statement if statement is not None else self.current_text,
                help=help_text or rule.help,
            )
        )

    # -- path handling ---------------------------------------------------
    def resolve(self, path: Path) -> Resolved:
        cached = self._paths.get(id(path))
        if cached is not None:
            return cached
        try:
            resolved = resolve(path, self.ctx)
        except PathError as exc:
            self.emit("OTTL006", exc.message, exc.loc)
            resolved = Resolved(types.ANY, path.identity)
        self._paths[id(path)] = resolved
        return resolved

    def enum_group(self, node: Node) -> str | None:
        if isinstance(node, Path):
            return self.resolve(node).enum_group
        return None

    # -- inference -------------------------------------------------------
    def infer(self, node: Node) -> str:
        cached = self._memo.get(id(node))
        if cached is not None:
            return cached
        result = self._infer_uncached(node)
        self._memo[id(node)] = result
        return result

    def _infer_uncached(self, node: Node) -> str:
        if isinstance(node, Literal):
            return node.type
        if isinstance(node, EnumSymbol):
            if node.name not in ENUM_SYMBOLS:
                self.emit("OTTL008", f"unknown enum symbol {node.name!r}", node.loc)
            return types.INT
        if isinstance(node, Path):
            return self.resolve(node).type
        if isinstance(node, ListLit):
            for item in node.items:
                self.infer(item)
            return types.SLICE
        if isinstance(node, MapLit):
            for key, value in node.pairs:
                key_type = self.infer(key)
                if key_type not in (types.STRING, types.ANY):
                    self.emit(
                        "OTTL004",
                        f"map keys must be strings but got {types.label(key_type)}",
                        key.loc,
                    )
                self.infer(value)
            return types.MAP
        if isinstance(node, Call):
            return self._check_call(node)
        if isinstance(node, Lambda):
            return types.ANY
        if isinstance(node, Unary):
            return self._infer_unary(node)
        if isinstance(node, NotOp):
            operand = self.infer(node.operand)
            if operand not in (types.BOOL, types.ANY):
                self.emit(
                    "OTTL012",
                    f"'not' requires a boolean operand but got {types.label(operand)}",
                    node.operand.loc,
                )
            return types.BOOL
        if isinstance(node, Binary):
            return self._infer_binary(node)
        if isinstance(node, Index):
            base = self.infer(node.base)
            self.infer(node.index)
            if base not in (types.MAP, types.SLICE, types.ANY):
                self.emit(
                    "OTTL004",
                    f"{types.label(base)} values are not indexable",
                    node.base.loc,
                )
                return types.ANY
            return types.ANY
        return types.ANY

    def _infer_unary(self, node: Unary) -> str:
        operand = self.infer(node.operand)
        if operand not in (types.INT, types.DOUBLE, types.DURATION, types.ANY):
            self.emit(
                "OTTL010",
                f"unary {node.op!r} requires a numeric operand but got {types.label(operand)}",
                node.operand.loc,
            )
            return types.ANY
        return operand

    def _infer_binary(self, node: Binary) -> str:
        op = node.op
        if op in _LOGICAL_OPS:
            for side in (node.left, node.right):
                side_type = self.infer(side)
                if side_type not in (types.BOOL, types.ANY):
                    self.emit(
                        "OTTL012",
                        f"{op!r} requires boolean operands but got {types.label(side_type)}",
                        side.loc,
                    )
            return types.BOOL

        left_type = self.infer(node.left)
        right_type = self.infer(node.right)

        if op in _COMPARISON_OPS:
            if op in _ORDERING_OPS:
                for side, side_type in ((node.left, left_type), (node.right, right_type)):
                    if side_type not in types.ORDERABLE and side_type != types.ANY:
                        self.emit(
                            "OTTL012",
                            f"operator {op!r} cannot order {types.label(side_type)} values",
                            side.loc,
                        )
            self._check_enum_comparison(node)
            return types.BOOL

        return self._infer_math(node, left_type, right_type)

    def _infer_math(self, node: Binary, left_type: str, right_type: str) -> str:
        op = node.op
        if (
            op == "/"
            and isinstance(node.right, Literal)
            and node.right.type in (types.INT, types.DOUBLE)
            and node.right.value == 0
        ):
            self.emit("OTTL011", "division by a literal zero", node.right.loc)

        if left_type in (types.TIME, types.DURATION) or right_type in (
            types.TIME,
            types.DURATION,
        ):
            return self._time_math(node, left_type, right_type)

        if left_type not in (types.INT, types.DOUBLE, types.ANY) or right_type not in (
            types.INT,
            types.DOUBLE,
            types.ANY,
        ):
            self.emit(
                "OTTL010",
                f"operator {op!r} requires numeric operands but got "
                f"{types.label(left_type)} and {types.label(right_type)}",
                node.loc,
            )
            return types.ANY

        if {left_type, right_type} == {types.INT, types.DOUBLE}:
            self.emit(
                "OTTL010",
                "math expression mixes int64 and float64 operands",
                node.loc,
            )
            return types.DOUBLE

        if left_type == types.ANY or right_type == types.ANY:
            return types.ANY
        return left_type

    def _time_math(self, node: Binary, left_type: str, right_type: str) -> str:
        op = node.op
        if op in ("*", "/"):
            self.emit(
                "OTTL010",
                "time and duration values only support the + and - operators",
                node.loc,
            )
            return types.ANY
        if left_type == types.ANY or right_type == types.ANY:
            return types.ANY
        if left_type == types.TIME and right_type == types.TIME:
            if op == "-":
                return types.DURATION
            self.emit("OTTL010", "cannot add two time.Time values", node.loc)
            return types.ANY
        if left_type == types.TIME and right_type == types.DURATION:
            return types.TIME
        if left_type == types.DURATION and right_type == types.TIME:
            if op == "+":
                return types.TIME
            self.emit("OTTL010", "cannot subtract a time.Time from a time.Duration", node.loc)
            return types.ANY
        if left_type == types.DURATION and right_type == types.DURATION:
            return types.DURATION
        self.emit(
            "OTTL010",
            "time/duration arithmetic with an incompatible operand",
            node.loc,
        )
        return types.ANY

    # -- calls -----------------------------------------------------------
    def _bind_arguments(
        self, call: Call, spec: FuncSpec
    ) -> dict[str, Node]:
        params = list(spec.params)
        by_name = {param.name: param for param in params}
        bound: dict[str, Node] = {}
        positional = 0
        seen_named = False

        for arg in call.args:
            if arg.name is not None:
                seen_named = True
                if arg.name not in by_name:
                    self.emit(
                        "OTTL003",
                        f"{call.name}() has no argument named {arg.name!r}",
                        arg.loc,
                    )
                    self.infer(arg.value)
                    continue
                if arg.name in bound:
                    self.emit(
                        "OTTL003",
                        f"argument {arg.name!r} is specified more than once",
                        arg.loc,
                    )
                    self.infer(arg.value)
                    continue
                bound[arg.name] = arg.value
                continue

            if seen_named:
                self.emit(
                    "OTTL003",
                    "positional argument follows a named argument",
                    arg.loc,
                )
            while positional < len(params) and params[positional].name in bound:
                positional += 1
            if positional >= len(params):
                self.emit(
                    "OTTL002",
                    f"{call.name}() accepts at most {len(params)} argument(s)",
                    arg.loc,
                )
                self.infer(arg.value)
            else:
                bound[params[positional].name] = arg.value
                positional += 1

        for param in params:
            if not param.optional and param.name not in bound:
                self.emit(
                    "OTTL002",
                    f"{call.name}() requires argument {param.name!r}",
                    call.loc,
                )
        return bound

    def _check_call(self, call: Call) -> str:
        spec = lookup(call.name)
        if spec is None:
            self.emit("OTTL001", f"unknown OTTL function {call.name!r}", call.loc)
            for arg in call.args:
                self.infer(arg.value)
            return types.ANY

        if spec.contexts is not None and self.ctx not in spec.contexts:
            allowed = ", ".join(sorted(spec.contexts))
            self.emit(
                "OTTL015",
                f"{call.name}() is only valid in contexts: {allowed}",
                call.loc,
            )

        bound = self._bind_arguments(call, spec)
        for param in spec.params:
            if param.name in bound:
                self._check_param(call, param, bound[param.name])

        if call.name == "set" and "target" in bound and "value" in bound:
            self._check_assignment(bound["target"], bound["value"])

        return spec.returns

    def _check_param(self, call: Call, param: Param, value: Node) -> None:
        if param.setter:
            if not isinstance(value, Path):
                self.emit(
                    "OTTL005",
                    f"{call.name}() argument {param.name!r} must be a writable path",
                    value.loc,
                )
                self.infer(value)
                return
            resolved = self.resolve(value)
            if resolved.read_only:
                self.emit(
                    "OTTL007",
                    f"{_render(value)} is read-only in the {self.ctx} context",
                    value.loc,
                )
            if param.type != types.ANY and not types.assignable(resolved.type, param.type):
                self.emit(
                    "OTTL004",
                    f"{call.name}() argument {param.name!r} expects "
                    f"{types.label(param.type)} but path is {types.label(resolved.type)}",
                    value.loc,
                )
            return

        actual = self.infer(value)
        if param.list_elem is not None:
            if isinstance(value, ListLit):
                for item in value.items:
                    item_type = self.infer(item)
                    if not types.assignable(item_type, param.list_elem):
                        self.emit(
                            "OTTL004",
                            f"{call.name}() argument {param.name!r} expects "
                            f"{types.label(param.list_elem)} elements but got "
                            f"{types.label(item_type)}",
                            item.loc,
                        )
            elif actual not in (types.SLICE, types.ANY):
                self.emit(
                    "OTTL004",
                    f"{call.name}() argument {param.name!r} expects a list of "
                    f"{types.label(param.list_elem)}",
                    value.loc,
                )
        elif param.type != types.ANY and not types.assignable(actual, param.type):
            self.emit(
                "OTTL004",
                f"{call.name}() argument {param.name!r} expects {types.label(param.type)} "
                f"but got {types.label(actual)}",
                value.loc,
            )

        if param.regex and isinstance(value, Literal) and value.type == types.STRING:
            self._validate_regex(value)

        if (
            param.enum_values is not None
            and isinstance(value, Literal)
            and value.type == types.STRING
            and value.value not in param.enum_values
        ):
            allowed = ", ".join(sorted(param.enum_values))
            self.emit(
                "OTTL018",
                f"{call.name}() argument {param.name!r} must be one of: {allowed}",
                value.loc,
            )

    def _check_assignment(self, target: Node, value: Node) -> None:
        if not isinstance(target, Path):
            return
        resolved = self.resolve(target)
        if resolved.read_only:
            return
        if (
            resolved.enum_group is not None
            and isinstance(value, Literal)
            and value.type == types.STRING
        ):
            self.emit(
                "OTTL008",
                f"{_render(target)} expects an int/enum value, not a string; "
                f"use a {resolved.enum_group.upper()} symbol",
                value.loc,
            )
            return
        value_type = self.infer(value)
        if resolved.type != types.ANY and not types.assignable(value_type, resolved.type):
            self.emit(
                "OTTL004",
                f"cannot assign {types.label(value_type)} to {_render(target)} "
                f"of type {types.label(resolved.type)}",
                value.loc,
            )
        if resolved.enum_group is not None:
            self._check_enum_symbol(resolved.enum_group, value, _render(target))

    def _check_enum_symbol(self, group: str, value: Node, where: str) -> None:
        if not isinstance(value, EnumSymbol):
            return
        info = ENUM_SYMBOLS.get(value.name)
        if info is None:
            return
        if info[0] != group:
            self.emit(
                "OTTL008",
                f"{value.name} is not a valid symbol for {where} (expected {group})",
                value.loc,
            )

    def _check_enum_comparison(self, node: Binary) -> None:
        for field_node, other in ((node.left, node.right), (node.right, node.left)):
            group = self.enum_group(field_node)
            if group is None:
                continue
            if isinstance(other, Literal) and other.type == types.STRING:
                self.emit(
                    "OTTL008",
                    f"{_render(field_node)} must be compared with an int/enum, not a string",
                    other.loc,
                )
            elif isinstance(other, EnumSymbol):
                self._check_enum_symbol(group, other, _render(field_node))

    def _validate_regex(self, literal: Literal) -> None:
        pattern = str(literal.value)
        for label, forbidden in _RE2_FORBIDDEN:
            if forbidden.search(pattern):
                self.emit(
                    "OTTL019",
                    f"regular expression uses RE2-incompatible {label}",
                    literal.loc,
                )
                return
        if _RE2_UNICODE_CLASS.search(pattern):
            return
        try:
            re.compile(pattern)
        except re.error as exc:
            self.emit(
                "OTTL009",
                f"invalid regular expression: {exc}",
                literal.loc,
            )

    # -- statement level -------------------------------------------------
    def _context_for(self, statement: Statement) -> str:
        if self.requested != "auto":
            return self.requested
        signals: list[tuple[str, Loc]] = []
        for node in walk(statement):
            if not isinstance(node, Path):
                continue
            root = node.root
            if root in SIGNAL_CONTEXTS:
                signals.append((root, node.loc))
            elif root != "resource" and root != "scope" and root in RELATIVE_HINTS:
                signals.append((RELATIVE_HINTS[root], node.loc))
        if not signals:
            return DEFAULT_CONTEXT
        chosen = signals[0][0]
        self.ctx = chosen
        allowed_aux = AUX_ROOTS.get(chosen, frozenset())
        conflicts = [loc for ctx, loc in signals[1:] if ctx != chosen and ctx not in allowed_aux]
        if conflicts:
            names = ", ".join(sorted({ctx for ctx, _ in signals}))
            for loc in conflicts:
                self.emit(
                    "OTTL016",
                    f"statement mixes multiple signal contexts: {names}",
                    loc,
                )
        return chosen

    def _scan_secrets(self, statement: Statement) -> None:
        matches: list[tuple[str, Literal]] = []
        for node in walk(statement):
            if not isinstance(node, Literal) or node.type != types.STRING:
                continue
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(str(node.value)):
                    matches.append((label, node))
                    break
        if not matches:
            return
        redacted = self.current_text
        for _, pattern in _SECRET_PATTERNS:
            redacted = pattern.sub("[REDACTED]", redacted)
        for _, node in matches:
            redacted = redacted.replace(str(node.value), "[REDACTED]")
            raw = getattr(node, "raw", None)
            if raw:
                redacted = redacted.replace(raw, "[REDACTED]")
        for label, node in matches:
            self.emit(
                "OTTL014",
                f"string literal matches a hard-coded {label} pattern",
                node.loc,
                statement=redacted,
            )

    def _check_constant_condition(self, statement: Statement) -> None:
        condition = statement.condition
        if statement.editor is None or not isinstance(condition, Literal):
            return
        if condition.type == types.BOOL:
            self.emit(
                "OTTL017",
                f"where clause is the constant {str(condition.value).lower()}; "
                "the editor is dead code or always runs",
                condition.loc,
            )

    def _check_duplicate_target(self, statement: Statement) -> None:
        editor = statement.editor
        if editor is None or editor.name != "set":
            return
        positional = [arg.value for arg in editor.args if arg.name is None]
        named = {arg.name: arg.value for arg in editor.args if arg.name is not None}
        target = named.get("target")
        if target is None and positional:
            target = positional[0]
        value = named.get("value")
        if value is None and len(positional) > 1:
            value = positional[1]
        if not isinstance(target, Path) or value is None:
            return
        key = _render(target)
        rendered_value = _render(value)
        previous = self._targets.get(key)
        if previous is not None and previous != rendered_value:
            self.emit(
                "OTTL020",
                f"{key} is assigned more than once with different values",
                target.loc,
            )
        self._targets[key] = rendered_value

    def analyze(self, statements: list[RawStatement]) -> list[Diagnostic]:
        for raw in statements:
            self.current_text = raw.text
            self.ctx = DEFAULT_CONTEXT if self.requested == "auto" else self.requested
            self._memo.clear()
            self._paths.clear()
            try:
                statement = parse_statement(raw.text, raw.line)
            except OttlSyntaxError as exc:
                self.emit("OTTL021", f"OTTL syntax error: {exc.message}", exc.loc)
                continue
            if self.requested == "auto":
                self.ctx = self._context_for(statement)
            self.infer_statement(statement)
            self._check_constant_condition(statement)
            self._check_duplicate_target(statement)
            self._scan_secrets(statement)
        return self.diagnostics

    def infer_statement(self, statement: Statement) -> None:
        if statement.editor is not None:
            self.infer(statement.editor)
        if statement.condition is not None:
            condition_type = self.infer(statement.condition)
            if condition_type not in (types.BOOL, types.ANY):
                self.emit(
                    "OTTL013",
                    f"where clause must be boolean but got {types.label(condition_type)}",
                    statement.condition.loc,
                )


def analyze_sources(
    sources: list[Source],
    context: str = "auto",
    *,
    min_severity: str | None = None,
) -> AnalysisResult:
    if context != "auto" and context not in CONTEXTS:
        raise ValueError(f"unknown context {context!r}")
    diagnostics: list[Diagnostic] = []
    total_statements = 0
    for source in sources:
        analyzer = _Analyzer(source.uri, context)
        diagnostics.extend(analyzer.analyze(source.statements))
        total_statements += len(source.statements)
    diagnostics.sort(key=Diagnostic.sort_key)
    if min_severity is not None and min_severity != "note":
        threshold = SEVERITY_ORDER[min_severity]
        diagnostics = [d for d in diagnostics if SEVERITY_ORDER[d.severity] >= threshold]
    return AnalysisResult(
        diagnostics=diagnostics,
        files=len(sources),
        statements=total_statements,
    )


def analyze_text(
    text: str,
    uri: str = "<text>",
    context: str = "auto",
) -> AnalysisResult:
    statements = split_statements(text)
    return analyze_sources([Source(uri=uri, statements=statements)], context=context)
