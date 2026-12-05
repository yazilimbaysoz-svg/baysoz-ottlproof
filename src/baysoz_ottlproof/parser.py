"""Recursive-descent / precedence-climbing parser for OTTL statements."""

from __future__ import annotations

from .ast import (
    Arg,
    Binary,
    Call,
    EnumSymbol,
    FieldAccess,
    Index,
    IndexAccess,
    Lambda,
    ListLit,
    Literal,
    MapLit,
    Node,
    NotOp,
    Path,
    Statement,
    Unary,
    join,
)
from .lexer import OttlSyntaxError, Token, tokenize
from .types import BOOL, BYTES, DOUBLE, INT, NIL, STRING

# Left binding power for each infix operator/keyword.  Right binding power is
# ``lbp + 1`` for left-associative operators.
_BINDING = {
    "or": (10, 11),
    "and": (20, 21),
    "==": (30, 31),
    "!=": (30, 31),
    "<": (30, 31),
    "<=": (30, 31),
    ">": (30, 31),
    ">=": (30, 31),
    "+": (40, 41),
    "-": (40, 41),
    "*": (50, 51),
    "/": (50, 51),
}

class _Parser:
    def __init__(self, tokens: list[Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    # -- token helpers ---------------------------------------------------
    def peek(self, offset: int = 0) -> Token:
        index = self.pos + offset
        if index >= len(self.tokens):
            return self.tokens[-1]
        return self.tokens[index]

    def advance(self) -> Token:
        tok = self.peek()
        self.pos += 1
        return tok

    def at_punct(self, value: str) -> bool:
        tok = self.peek()
        return tok.kind == "PUNCT" and tok.value == value

    def at_op(self, value: str) -> bool:
        tok = self.peek()
        return tok.kind == "OP" and tok.value == value

    def at_ident(self, value: str | None = None) -> bool:
        tok = self.peek()
        if tok.kind != "IDENT":
            return False
        return value is None or tok.value == value

    def expect_punct(self, value: str) -> Token:
        if not self.at_punct(value):
            tok = self.peek()
            raise OttlSyntaxError(
                f"expected {value!r} but found {tok.raw or tok.kind!r}", tok.loc
            )
        return self.advance()

    def expect_op(self, value: str) -> Token:
        if not self.at_op(value):
            tok = self.peek()
            raise OttlSyntaxError(
                f"expected {value!r} but found {tok.raw or tok.kind!r}", tok.loc
            )
        return self.advance()

    # -- entry points ----------------------------------------------------
    def parse_statement(self) -> Statement:
        if self.peek().kind == "EOF":
            raise OttlSyntaxError("empty statement", self.peek().loc)

        start = self.peek()
        expr = self.parse_expr(0)
        if isinstance(expr, Call) and not expr.is_converter:
            condition = None
            if self.at_ident("where"):
                self.advance()
                condition = self.parse_expr(0)
            if self.peek().kind != "EOF":
                tok = self.peek()
                raise OttlSyntaxError(f"unexpected token {tok.raw or tok.kind!r}", tok.loc)
            end = (condition or expr).loc
            return Statement(editor=expr, condition=condition, loc=join(start.loc, end))

        if self.peek().kind != "EOF":
            tok = self.peek()
            raise OttlSyntaxError(f"unexpected token {tok.raw or tok.kind!r}", tok.loc)
        return Statement(editor=None, condition=expr, loc=expr.loc)

    # -- expression parsing ---------------------------------------------
    def parse_expr(self, min_bp: int) -> Node:
        left = self.parse_prefix()
        while True:
            tok = self.peek()
            if tok.kind not in ("OP", "IDENT"):
                break
            op = tok.value
            if op not in _BINDING:
                break
            lbp, rbp = _BINDING[op]
            if lbp < min_bp:
                break
            self.advance()
            right = self.parse_expr(rbp)
            left = Binary(op=op, left=left, right=right, loc=join(left.loc, right.loc))
        return left

    def parse_prefix(self) -> Node:
        tok = self.peek()
        if tok.kind == "IDENT" and tok.value == "not":
            self.advance()
            operand = self.parse_expr(30)
            return NotOp(operand=operand, loc=join(tok.loc, operand.loc))
        if tok.kind == "OP" and tok.value in ("+", "-"):
            self.advance()
            operand = self.parse_expr(60)
            return Unary(op=tok.value, operand=operand, loc=join(tok.loc, operand.loc))
        node = self.parse_primary()
        return self.parse_postfix(node)

    def parse_postfix(self, node: Node) -> Node:
        while self.at_punct("["):
            self.advance()
            index = self.parse_expr(0)
            self.expect_punct("]")
            node = Index(base=node, index=index, loc=join(node.loc, index.loc))
        return node

    def parse_primary(self) -> Node:
        tok = self.peek()

        if tok.kind == "STRING":
            self.advance()
            return Literal(value=tok.value, type=STRING, raw=tok.raw, loc=tok.loc)

        if tok.kind == "INT":
            self.advance()
            return Literal(value=tok.value, type=INT, raw=tok.raw, loc=tok.loc)

        if tok.kind == "DOUBLE":
            self.advance()
            return Literal(value=tok.value, type=DOUBLE, raw=tok.raw, loc=tok.loc)

        if tok.kind == "BYTES":
            self.advance()
            return Literal(value=tok.value, type=BYTES, raw=tok.raw, loc=tok.loc)

        if tok.kind == "IDENT":
            if tok.value in ("true", "false"):
                self.advance()
                return Literal(value=(tok.value == "true"), type=BOOL, raw=tok.raw, loc=tok.loc)
            if tok.value == "nil":
                self.advance()
                return Literal(value=None, type=NIL, raw=tok.raw, loc=tok.loc)
            if self.peek(1).kind == "PUNCT" and self.peek(1).value == "(":
                return self.parse_call()
            if tok.value[0].isupper():
                self.advance()
                return EnumSymbol(name=tok.value, loc=tok.loc)
            return self.parse_path()

        if tok.kind == "PUNCT" and tok.value == "(":
            lambda_node = self.try_parse_lambda()
            if lambda_node is not None:
                return lambda_node
            self.advance()
            inner = self.parse_expr(0)
            self.expect_punct(")")
            return inner

        if tok.kind == "PUNCT" and tok.value == "[":
            self.advance()
            items: list[Node] = []
            if not self.at_punct("]"):
                while True:
                    items.append(self.parse_expr(0))
                    if self.at_punct(","):
                        self.advance()
                        if self.at_punct("]"):
                            break
                        continue
                    break
            close = self.expect_punct("]")
            return ListLit(items=tuple(items), loc=join(tok.loc, close.loc))

        if tok.kind == "PUNCT" and tok.value == "{":
            self.advance()
            pairs: list[tuple[Node, Node]] = []
            if not self.at_punct("}"):
                while True:
                    key = self.parse_expr(0)
                    self.expect_punct(":")
                    value = self.parse_expr(0)
                    pairs.append((key, value))
                    if self.at_punct(","):
                        self.advance()
                        if self.at_punct("}"):
                            break
                        continue
                    break
            close = self.expect_punct("}")
            return MapLit(pairs=tuple(pairs), loc=join(tok.loc, close.loc))

        raise OttlSyntaxError(f"unexpected token {tok.raw or tok.kind!r}", tok.loc)

    def parse_path(self) -> Path:
        root_tok = self.advance()
        accessors: list[FieldAccess | IndexAccess] = []
        end = root_tok.loc
        while True:
            if self.at_punct(".") and self.peek(1).kind == "IDENT":
                self.advance()
                field_tok = self.advance()
                accessors.append(FieldAccess(name=field_tok.value, loc=field_tok.loc))
                end = field_tok.loc
                continue
            if self.at_punct("["):
                open_tok = self.advance()
                index = self.parse_expr(0)
                close = self.expect_punct("]")
                accessors.append(IndexAccess(expr=index, loc=open_tok.loc))
                end = join(open_tok.loc, close.loc)
                continue
            break
        return Path(root=root_tok.value, accessors=tuple(accessors), loc=join(root_tok.loc, end))

    def parse_call(self) -> Call:
        name_tok = self.advance()
        self.expect_punct("(")
        args: list[Arg] = []
        if not self.at_punct(")"):
            while True:
                arg_start = self.peek()
                if self.at_ident() and self.peek(1).kind == "OP" and self.peek(1).value == "=":
                    arg_name = self.advance().value
                    self.advance()
                    value = self.parse_expr(0)
                    args.append(Arg(name=arg_name, value=value, loc=arg_start.loc))
                else:
                    value = self.parse_expr(0)
                    args.append(Arg(name=None, value=value, loc=value.loc))
                if self.at_punct(","):
                    self.advance()
                    if self.at_punct(")"):
                        break
                    continue
                break
        close = self.expect_punct(")")
        return Call(
            name=name_tok.value,
            args=tuple(args),
            is_converter=name_tok.value[0].isupper(),
            loc=join(name_tok.loc, close.loc),
        )

    def try_parse_lambda(self) -> Lambda | None:
        if not self.at_punct("("):
            return None
        saved = self.pos
        open_tok = self.advance()
        params: list[str] = []
        if not self.at_punct(")"):
            while True:
                if not self.at_ident():
                    self.pos = saved
                    return None
                params.append(self.advance().value)
                if self.at_punct(","):
                    self.advance()
                    continue
                break
        if not self.at_punct(")"):
            self.pos = saved
            return None
        self.advance()
        if not self.at_op("=>"):
            self.pos = saved
            return None
        self.advance()
        body = self.parse_expr(0)
        return Lambda(params=tuple(params), body=body, loc=join(open_tok.loc, body.loc))


def parse_statement(text: str, base_line: int = 1) -> Statement:
    """Parse a single logical OTTL statement."""
    tokens = tokenize(text, base_line)
    return _Parser(tokens).parse_statement()

