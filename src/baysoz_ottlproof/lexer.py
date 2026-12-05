"""A small, strict lexer for the OpenTelemetry Transformation Language (OTTL)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .ast import Loc

_WHITESPACE = " \t\r\n\f\v"
_IDENT_START = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_")
_IDENT_CONT = _IDENT_START | set("0123456789")
_HEX = set("0123456789abcdefABCDEF")
_TWO_CHAR_OPS = ("==", "!=", "<=", ">=", "=>")
_ONE_CHAR_OPS = set("<>+-*/=")
_PUNCT = set("()[]{},.:")


class OttlSyntaxError(Exception):
    """Raised when OTTL source cannot be tokenized or parsed."""

    def __init__(self, message: str, loc: Loc) -> None:
        super().__init__(message)
        self.message = message
        self.loc = loc


@dataclass(frozen=True)
class Token:
    kind: str
    value: Any
    raw: str
    loc: Loc


def _loc(line: int, col: int, end_line: int, end_col: int) -> Loc:
    return Loc(line, col, end_line, end_col)


def _decode_string(raw: str, line: int, col: int) -> str:
    out: list[str] = []
    i = 1
    end = len(raw) - 1
    while i < end:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= end:
            raise OttlSyntaxError(
                "dangling escape in string literal", _loc(line, col, line, col + 1)
            )
        esc = raw[i + 1]
        i += 2
        if esc == "\\":
            out.append("\\")
        elif esc == '"':
            out.append('"')
        elif esc == "/":
            out.append("/")
        elif esc == "n":
            out.append("\n")
        elif esc == "t":
            out.append("\t")
        elif esc == "r":
            out.append("\r")
        elif esc == "b":
            out.append("\b")
        elif esc == "f":
            out.append("\f")
        elif esc == "a":
            out.append("\a")
        elif esc == "v":
            out.append("\v")
        elif esc == "x":
            hexpart = raw[i : i + 2]
            if len(hexpart) != 2 or any(c not in _HEX for c in hexpart):
                raise OttlSyntaxError("invalid \\x escape", _loc(line, col, line, col + 1))
            out.append(chr(int(hexpart, 16)))
            i += 2
        elif esc == "u":
            hexpart = raw[i : i + 4]
            if len(hexpart) != 4 or any(c not in _HEX for c in hexpart):
                raise OttlSyntaxError("invalid \\u escape", _loc(line, col, line, col + 1))
            out.append(chr(int(hexpart, 16)))
            i += 4
        else:
            raise OttlSyntaxError(
                f"unknown escape sequence \\{esc} in string literal",
                _loc(line, col, line, col + 1),
            )
    return "".join(out)


def _decode_raw_string(raw: str) -> str:
    return raw[1:-1]


def tokenize(text: str, base_line: int = 1) -> list[Token]:
    """Tokenize an OTTL logical statement.

    ``text`` may contain newlines (continuation lines); ``base_line`` is the
    absolute 1-based line number of the first character.
    """
    tokens: list[Token] = []
    i = 0
    line = base_line
    col = 1
    n = len(text)

    def advance(count: int = 1) -> None:
        nonlocal i, line, col
        for _ in range(count):
            if i < n and text[i] == "\n":
                line += 1
                col = 1
            else:
                col += 1
            i += 1

    while i < n:
        ch = text[i]

        if ch in _WHITESPACE:
            advance()
            continue

        if ch == "#":
            while i < n and text[i] != "\n":
                advance()
            continue

        start_line, start_col, start_i = line, col, i

        if ch == '"':
            advance()
            escaped = False
            while i < n:
                cur = text[i]
                if escaped:
                    escaped = False
                    advance()
                    continue
                if cur == "\\":
                    escaped = True
                    advance()
                    continue
                if cur == '"':
                    advance()
                    break
                advance()
            else:
                raise OttlSyntaxError(
                    "unterminated string literal", _loc(start_line, start_col, line, col)
                )
            raw = text[start_i:i]
            value = _decode_string(raw, start_line, start_col)
            tokens.append(Token("STRING", value, raw, _loc(start_line, start_col, line, col)))
            continue

        if ch == "`":
            advance()
            while i < n and text[i] != "`":
                advance()
            if i >= n:
                raise OttlSyntaxError(
                    "unterminated raw string literal", _loc(start_line, start_col, line, col)
                )
            advance()
            raw = text[start_i:i]
            tokens.append(
                Token(
                    "STRING",
                    _decode_raw_string(raw),
                    raw,
                    _loc(start_line, start_col, line, col),
                )
            )
            continue

        if ch.isdigit() or (ch == "." and i + 1 < n and text[i + 1].isdigit()):
            if ch == "0" and i + 1 < n and text[i + 1] in "xX":
                advance(2)
                hex_start = i
                while i < n and text[i] in _HEX:
                    advance()
                hexpart = text[hex_start:i]
                if not hexpart:
                    raise OttlSyntaxError(
                        "byte slice literal requires hexadecimal digits",
                        _loc(start_line, start_col, line, col),
                    )
                if len(hexpart) % 2 != 0:
                    raise OttlSyntaxError(
                        "byte slice literal requires an even number of hex digits",
                        _loc(start_line, start_col, line, col),
                    )
                tokens.append(
                    Token(
                        "BYTES",
                        bytes.fromhex(hexpart),
                        text[start_i:i],
                        _loc(start_line, start_col, line, col),
                    )
                )
                continue

            is_double = False
            while i < n and text[i].isdigit():
                advance()
            if i < n and text[i] == ".":
                is_double = True
                advance()
                while i < n and text[i].isdigit():
                    advance()
            raw = text[start_i:i]
            if is_double:
                tokens.append(
                    Token("DOUBLE", float(raw), raw, _loc(start_line, start_col, line, col))
                )
            else:
                tokens.append(Token("INT", int(raw), raw, _loc(start_line, start_col, line, col)))
            continue

        if ch in _IDENT_START:
            while i < n and text[i] in _IDENT_CONT:
                advance()
            raw = text[start_i:i]
            tokens.append(Token("IDENT", raw, raw, _loc(start_line, start_col, line, col)))
            continue

        two = text[i : i + 2]
        if two in _TWO_CHAR_OPS:
            advance(2)
            tokens.append(Token("OP", two, two, _loc(start_line, start_col, line, col)))
            continue

        if ch in _ONE_CHAR_OPS:
            advance()
            tokens.append(Token("OP", ch, ch, _loc(start_line, start_col, line, col)))
            continue

        if ch in _PUNCT:
            advance()
            tokens.append(Token("PUNCT", ch, ch, _loc(start_line, start_col, line, col)))
            continue

        raise OttlSyntaxError(
            f"unexpected character {ch!r}", _loc(start_line, start_col, line, col + 1)
        )

    tokens.append(Token("EOF", None, "", _loc(line, col, line, col)))
    return tokens
