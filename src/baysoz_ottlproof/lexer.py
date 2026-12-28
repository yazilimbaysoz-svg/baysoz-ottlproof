# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""OTTL lexer with bounded nesting and exact source positions.

Attribution: Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass

from .errors import MAX_PAREN_DEPTH, MAX_SOURCE_LENGTH, MAX_TOKENS, OttlError

_OPERATORS = ("==", "!=", "<=", ">=", "=~", "!", "<", ">", "+", "-")
_PUNCT = "(),[]{}.:"


@dataclass(frozen=True)
class Token:
    kind: str
    value: object
    line: int
    col: int


def tokenize(source: str) -> list[Token]:
    """Tokenize a single OTTL statement or condition."""
    if len(source) > MAX_SOURCE_LENGTH:
        raise OttlError("OTTL-COMPLEXITY", "statement exceeds maximum source length")
    tokens: list[Token] = []
    line = 1
    col = 1
    nesting = 0
    idx = 0
    length = len(source)
    while idx < length:
        char = source[idx]
        if char in " \t\r":
            idx += 1
            col += 1
            continue
        if char == "\n":
            idx += 1
            line += 1
            col = 1
            continue
        if char in "'\"":
            quote = char
            start_line, start_col = line, col
            idx += 1
            col += 1
            chars: list[str] = []
            closed = False
            while idx < length:
                current = source[idx]
                if current == "\n":
                    raise OttlError(
                        "OTTL-SYNTAX", "newline inside string literal", start_line, start_col
                    )
                if current == "\\":
                    if idx + 1 >= length:
                        raise OttlError(
                            "OTTL-SYNTAX", "dangling escape in string", start_line, start_col
                        )
                    esc = source[idx + 1]
                    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"'}
                    if esc not in escapes:
                        raise OttlError(
                            "OTTL-SYNTAX",
                            f"unsupported escape '\\{esc}'",
                            start_line,
                            start_col,
                        )
                    chars.append(escapes[esc])
                    idx += 2
                    col += 2
                    continue
                if current == quote:
                    idx += 1
                    col += 1
                    closed = True
                    break
                chars.append(current)
                idx += 1
                col += 1
            if not closed:
                raise OttlError(
                    "OTTL-SYNTAX", "unterminated string literal", start_line, start_col
                )
            tokens.append(Token("STRING", "".join(chars), start_line, start_col))
            continue
        if char.isdigit() or (char == "-" and idx + 1 < length and source[idx + 1].isdigit()):
            start_line, start_col = line, col
            start = idx
            if char == "-":
                idx += 1
                col += 1
            while idx < length and source[idx].isdigit():
                idx += 1
                col += 1
            is_float = False
            if idx < length and source[idx] == "." and idx + 1 < length and source[idx + 1].isdigit():
                is_float = True
                idx += 1
                col += 1
                while idx < length and source[idx].isdigit():
                    idx += 1
                    col += 1
            literal = source[start:idx]
            tokens.append(
                Token("NUMBER", float(literal) if is_float else int(literal), start_line, start_col)
            )
            continue
        if char.isalpha() or char == "_":
            start_line, start_col = line, col
            start = idx
            while idx < length and (source[idx].isalnum() or source[idx] == "_"):
                idx += 1
                col += 1
            word = source[start:idx]
            if word in ("and", "or", "not", "where"):
                tokens.append(Token("OP", word, start_line, start_col))
            elif word in ("true", "false", "nil"):
                value = {"true": True, "false": False, "nil": None}[word]
                tokens.append(Token("LITERAL", value, start_line, start_col))
            else:
                tokens.append(Token("IDENT", word, start_line, start_col))
            continue
        matched = next((op for op in _OPERATORS if source.startswith(op, idx)), None)
        if matched is not None:
            tokens.append(Token("OP", matched, line, col))
            idx += len(matched)
            col += len(matched)
            continue
        if char in "([{":
            nesting += 1
            if nesting > MAX_PAREN_DEPTH:
                raise OttlError(
                    "OTTL-DEPTH",
                    f"expression nesting exceeds depth limit {MAX_PAREN_DEPTH}",
                    line,
                    col,
                )
            tokens.append(Token("PUNCT", char, line, col))
        elif char in ")]}":
            nesting -= 1
            if nesting < 0:
                raise OttlError("OTTL-SYNTAX", "unmatched closing delimiter", line, col)
            tokens.append(Token("PUNCT", char, line, col))
        elif char in _PUNCT:
            tokens.append(Token("PUNCT", char, line, col))
        else:
            raise OttlError("OTTL-SYNTAX", f"unexpected character {char!r}", line, col)
        idx += 1
        col += 1
    if nesting != 0:
        raise OttlError("OTTL-SYNTAX", "unclosed delimiter", line, col)
    if len(tokens) > MAX_TOKENS:
        raise OttlError("OTTL-COMPLEXITY", "statement exceeds maximum token count")
    tokens.append(Token("EOF", None, line, col))
    return tokens
