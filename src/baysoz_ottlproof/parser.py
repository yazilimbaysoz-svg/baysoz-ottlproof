# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Recursive-descent OTTL parser with hard complexity bounds.

Attribution: Baysöz Labs <baysozlabs@proton.me>

Grammar covers OTTL conditions and editor/converter statements:
  condition := or_expr
  statement := call_expr ['where' or_expr]
  or_expr   := and_expr ('or' and_expr)*
  and_expr  := unary_expr ('and' unary_expr)*
  unary_expr := 'not' unary_expr | comparison
  comparison := primary (('=='|'!='|'<'|'<='|'>'|'>=') primary)?
  primary   := literal | path | call | list | map | '(' or_expr ')'
"""

from __future__ import annotations

from .ast_nodes import (
    BinaryExpr,
    CallExpr,
    Expr,
    ListExpr,
    Literal,
    MapExpr,
    PathExpr,
    Span,
    Statement,
    UnaryExpr,
)
from .errors import MAX_AST_DEPTH, MAX_ITERATIONS, OttlError
from .lexer import Token, tokenize

_COMPARISONS = frozenset({"==", "!=", "<", "<=", ">", ">="})


class Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._pos = 0
        self._depth = 0

    def _peek(self) -> Token:
        return self._tokens[self._pos]

    def _advance(self) -> Token:
        token = self._tokens[self._pos]
        if token.kind != "EOF":
            self._pos += 1
        return token

    def _expect(self, kind: str, value: object | None = None) -> Token:
        token = self._peek()
        if token.kind != kind or (value is not None and token.value != value):
            expected = repr(value) if value is not None else kind
            raise OttlError(
                "OTTL-SYNTAX",
                f"expected {expected}, got {token.value!r}",
                token.line,
                token.col,
            )
        return self._advance()

    def _enter(self, token: Token) -> None:
        self._depth += 1
        if self._depth > MAX_AST_DEPTH:
            raise OttlError(
                "OTTL-DEPTH",
                f"AST nesting exceeds depth limit {MAX_AST_DEPTH}",
                token.line,
                token.col,
            )

    def _exit(self) -> None:
        self._depth -= 1

    def parse_statement(self) -> Statement:
        start = self._peek()
        expr = self.parse_or()
        condition: Expr | None = None
        if self._peek().kind == "OP" and self._peek().value == "where":
            self._advance()
            condition = self.parse_or()
        if self._peek().kind != "EOF":
            token = self._peek()
            if token.value == "," and expr.__class__ is CallExpr:
                raise OttlError(
                    "OTTL-SYNTAX",
                    "trailing comma after statement requires list syntax",
                    token.line,
                    token.col,
                )
            raise OttlError(
                "OTTL-SYNTAX", f"unexpected trailing token {token.value!r}", token.line, token.col
            )
        expr_span = getattr(expr, "span", Span(start.line, start.col, start.col))
        return Statement(expr, condition, "", expr_span)

    def parse_or(self) -> Expr:
        token = self._peek()
        self._enter(token)
        try:
            node = self.parse_and()
            count = 0
            while self._peek().kind == "OP" and self._peek().value == "or":
                count += 1
                if count > MAX_ITERATIONS:
                    raise OttlError("OTTL-COMPLEXITY", "too many boolean operands")
                op = self._advance()
                right = self.parse_and()
                span = Span(token.line, token.col, getattr(right, "span", op).end_col)
                node = BinaryExpr("or", node, right, span)
            return node
        finally:
            self._exit()

    def parse_and(self) -> Expr:
        token = self._peek()
        self._enter(token)
        try:
            node = self.parse_unary()
            count = 0
            while self._peek().kind == "OP" and self._peek().value == "and":
                count += 1
                if count > MAX_ITERATIONS:
                    raise OttlError("OTTL-COMPLEXITY", "too many boolean operands")
                self._advance()
                right = self.parse_unary()
                span = Span(token.line, token.col, getattr(right, "span", token).end_col)
                node = BinaryExpr("and", node, right, span)
            return node
        finally:
            self._exit()

    def parse_unary(self) -> Expr:
        token = self._peek()
        self._enter(token)
        try:
            if token.kind == "OP" and token.value == "not":
                self._advance()
                operand = self.parse_unary()
                span = Span(token.line, token.col, getattr(operand, "span", token).end_col)
                return UnaryExpr("not", operand, span)
            return self.parse_comparison()
        finally:
            self._exit()

    def parse_comparison(self) -> Expr:
        token = self._peek()
        self._enter(token)
        try:
            left = self.parse_primary()
            if self._peek().kind == "OP" and self._peek().value in _COMPARISONS:
                op = self._advance()
                right = self.parse_primary()
                span = Span(token.line, token.col, getattr(right, "span", token).end_col)
                return BinaryExpr(str(op.value), left, right, span)
            return left
        finally:
            self._exit()

    def parse_primary(self) -> Expr:
        token = self._peek()
        self._enter(token)
        try:
            if token.kind == "STRING" or token.kind == "NUMBER" or token.kind == "LITERAL":
                self._advance()
                return Literal(token.value, Span(token.line, token.col, token.col + 1))
            if token.kind == "PUNCT" and token.value == "(":
                self._advance()
                inner = self.parse_or()
                closing = self._expect("PUNCT", ")")
                return self._with_span(inner, Span(token.line, token.col, closing.col + 1))
            if token.kind == "PUNCT" and token.value == "[":
                return self._parse_list()
            if token.kind == "PUNCT" and token.value == "{":
                return self._parse_map()
            if token.kind == "IDENT":
                self._advance()
                if self._peek().kind == "PUNCT" and self._peek().value == "(":
                    return self._parse_call(token)
                return self._parse_path(token)
            raise OttlError(
                "OTTL-SYNTAX", f"unexpected token {token.value!r}", token.line, token.col
            )
        finally:
            self._exit()

    @staticmethod
    def _with_span(node: Expr, span: Span) -> Expr:
        if isinstance(node, Literal):
            return Literal(node.value, span)
        if isinstance(node, PathExpr):
            return PathExpr(node.root, node.segments, span)
        if isinstance(node, CallExpr):
            return CallExpr(node.name, node.args, span)
        if isinstance(node, ListExpr):
            return ListExpr(node.items, span)
        if isinstance(node, MapExpr):
            return MapExpr(node.entries, span)
        if isinstance(node, UnaryExpr):
            return UnaryExpr(node.op, node.operand, span)
        return BinaryExpr(node.op, node.left, node.right, span)

    def _parse_call(self, name_token: Token) -> CallExpr:
        self._expect("PUNCT", "(")
        args: list[Expr] = []
        if not (self._peek().kind == "PUNCT" and self._peek().value == ")"):
            while True:
                args.append(self.parse_or())
                if self._peek().kind == "PUNCT" and self._peek().value == ",":
                    comma = self._advance()
                    if self._peek().kind == "PUNCT" and self._peek().value == ")":
                        raise OttlError(
                            "OTTL-SYNTAX", "trailing comma in function call", comma.line, comma.col
                        )
                    continue
                break
        closing = self._expect("PUNCT", ")")
        return CallExpr(
            str(name_token.value),
            tuple(args),
            Span(name_token.line, name_token.col, closing.col + 1),
        )

    def _parse_path(self, root_token: Token) -> PathExpr:
        segments: list[str | int] = []
        last = root_token
        count = 0
        while True:
            token = self._peek()
            if token.kind == "PUNCT" and token.value == ".":
                self._advance()
                ident = self._expect("IDENT")
                segments.append(str(ident.value))
                last = ident
            elif token.kind == "PUNCT" and token.value == "[":
                self._advance()
                inner = self._peek()
                if inner.kind == "STRING":
                    self._advance()
                    segments.append(str(inner.value))
                elif inner.kind == "NUMBER" and isinstance(inner.value, int):
                    self._advance()
                    segments.append(int(inner.value))
                else:
                    raise OttlError(
                        "OTTL-PATH",
                        "path index must be a string literal or non-negative integer",
                        inner.line,
                        inner.col,
                    )
                last = self._expect("PUNCT", "]")
            else:
                break
            count += 1
            if count > MAX_ITERATIONS:
                raise OttlError("OTTL-COMPLEXITY", "path contains too many segments")
        return PathExpr(
            str(root_token.value),
            tuple(segments),
            Span(root_token.line, root_token.col, last.col + 1),
        )

    def _parse_list(self) -> ListExpr:
        opening = self._expect("PUNCT", "[")
        items: list[Expr] = []
        if not (self._peek().kind == "PUNCT" and self._peek().value == "]"):
            while True:
                items.append(self.parse_or())
                if self._peek().kind == "PUNCT" and self._peek().value == ",":
                    self._advance()
                    continue
                break
        closing = self._expect("PUNCT", "]")
        return ListExpr(tuple(items), Span(opening.line, opening.col, closing.col + 1))

    def _parse_map(self) -> MapExpr:
        opening = self._expect("PUNCT", "{")
        entries: list[tuple[str, Expr]] = []
        if not (self._peek().kind == "PUNCT" and self._peek().value == "}"):
            while True:
                key_token = self._expect("STRING")
                self._expect("PUNCT", ":")
                entries.append((str(key_token.value), self.parse_or()))
                if self._peek().kind == "PUNCT" and self._peek().value == ",":
                    self._advance()
                    continue
                break
        closing = self._expect("PUNCT", "}")
        return MapExpr(tuple(entries), Span(opening.line, opening.col, closing.col + 1))


def parse_statement(source: str) -> Statement:
    """Parse one OTTL statement, preserving source text for diagnostics."""
    statement = Parser(tokenize(source)).parse_statement()
    return Statement(statement.expr, statement.condition, source, statement.span)


def parse_condition(source: str) -> Expr:
    """Parse one standalone OTTL condition expression."""
    return Parser(tokenize(source)).parse_or()
