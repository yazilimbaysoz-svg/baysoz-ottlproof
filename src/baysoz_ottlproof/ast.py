"""Abstract syntax tree for the OTTL subset understood by baysoz-ottlproof."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Loc:
    """Absolute source location span (1-based line and column)."""

    line: int
    col: int
    end_line: int
    end_col: int


def join(first: Loc, last: Loc) -> Loc:
    return Loc(first.line, first.col, last.end_line, last.end_col)


@dataclass
class Node:
    loc: Loc


@dataclass
class Literal(Node):
    value: Any
    type: str
    raw: str


@dataclass
class EnumSymbol(Node):
    name: str


@dataclass
class FieldAccess:
    name: str
    loc: Loc


@dataclass
class IndexAccess:
    expr: "Expr"
    loc: Loc


Accessor = FieldAccess | IndexAccess


@dataclass
class Path(Node):
    root: str
    accessors: tuple[Accessor, ...] = field(default_factory=tuple)

    @property
    def identity(self) -> tuple[str, ...]:
        parts: list[str] = [self.root]
        for acc in self.accessors:
            if isinstance(acc, FieldAccess):
                parts.append(acc.name)
            else:
                parts.append("[]")
        return tuple(parts)


@dataclass
class ListLit(Node):
    items: tuple["Expr", ...] = field(default_factory=tuple)


@dataclass
class MapLit(Node):
    pairs: tuple[tuple["Expr", "Expr"], ...] = field(default_factory=tuple)


@dataclass
class Arg:
    name: str | None
    value: "Expr"
    loc: Loc


@dataclass
class Call(Node):
    name: str
    args: tuple[Arg, ...] = field(default_factory=tuple)
    is_converter: bool = False


@dataclass
class Lambda(Node):
    params: tuple[str, ...] = field(default_factory=tuple)
    body: "Expr | None" = None


@dataclass
class Unary(Node):
    op: str
    operand: "Expr"


@dataclass
class Binary(Node):
    op: str
    left: "Expr"
    right: "Expr"


@dataclass
class NotOp(Node):
    operand: "Expr"


@dataclass
class Index(Node):
    base: "Expr"
    index: "Expr"


@dataclass
class Statement:
    editor: Call | None
    condition: "Expr | None"
    loc: Loc


Expr = (
    Literal | EnumSymbol | Path | ListLit | MapLit | Call | Lambda | Unary | Binary | NotOp | Index
)


def walk(node: Expr | Statement | Arg | None):
    """Yield every AST node reachable from ``node`` (pre-order)."""
    if node is None:
        return
    if isinstance(node, Statement):
        if node.editor is not None:
            yield node.editor
            yield from walk(node.editor)
        if node.condition is not None:
            yield node.condition
            yield from walk(node.condition)
        return
    if isinstance(node, Arg):
        yield from walk(node.value)
        return
    yield node
    if isinstance(node, (Literal, EnumSymbol)):
        return
    if isinstance(node, Path):
        for acc in node.accessors:
            if isinstance(acc, IndexAccess):
                yield from walk(acc.expr)
        return
    if isinstance(node, ListLit):
        for item in node.items:
            yield from walk(item)
        return
    if isinstance(node, MapLit):
        for key, value in node.pairs:
            yield from walk(key)
            yield from walk(value)
        return
    if isinstance(node, Call):
        for arg in node.args:
            yield from walk(arg)
        return
    if isinstance(node, Lambda):
        yield from walk(node.body)
        return
    if isinstance(node, Unary):
        yield from walk(node.operand)
        return
    if isinstance(node, NotOp):
        yield from walk(node.operand)
        return
    if isinstance(node, Binary):
        yield from walk(node.left)
        yield from walk(node.right)
        return
    if isinstance(node, Index):
        yield from walk(node.base)
        yield from walk(node.index)
        return
