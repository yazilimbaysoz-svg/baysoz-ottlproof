"""Source ingestion: OTTL statement splitting and collector YAML extraction."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .lexer import OttlSyntaxError, _decode_string


@dataclass(frozen=True)
class RawStatement:
    text: str
    line: int


def _balance_ahead(text: str, start: int, depth: int) -> bool:
    """Return True when the bracket stack closes again before end of text."""
    in_string = False
    in_raw = False
    in_comment = False
    escaped = False
    index = start
    length = len(text)
    while index < length:
        ch = text[index]
        if in_comment:
            if ch == "\n":
                in_comment = False
            index += 1
            continue
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue
        if in_raw:
            if ch == "`":
                in_raw = False
            index += 1
            continue
        if ch == '"':
            in_string = True
        elif ch == "`":
            in_raw = True
        elif ch == "#":
            in_comment = True
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if depth <= 0:
            return True
        index += 1
    return depth <= 0


def split_statements(text: str, start_line: int = 1) -> list[RawStatement]:
    """Split a text blob into logical OTTL statements.

    Newlines terminate a statement when brackets are balanced.  Multi-line
    statements are supported while they remain balanced, but an unbalanced
    fragment is flushed at its newline so a single malformed line cannot
    swallow the rest of a file.
    """
    result: list[RawStatement] = []
    buffer: list[str] = []
    buf_line: int | None = None
    depth = 0
    in_string = False
    in_raw = False
    in_comment = False
    escaped = False
    line = start_line
    index = 0
    length = len(text)

    def mark() -> None:
        nonlocal buf_line
        if buf_line is None:
            buf_line = line

    def flush() -> None:
        nonlocal buffer, buf_line
        statement = "".join(buffer).strip()
        if statement:
            result.append(RawStatement(statement, buf_line if buf_line is not None else line))
        buffer = []
        buf_line = None

    while index < length:
        ch = text[index]

        if in_comment:
            if ch == "\n":
                in_comment = False
                if depth == 0 or not _balance_ahead(text, index + 1, depth):
                    flush()
                    depth = 0
                else:
                    buffer.append(ch)
                line += 1
            index += 1
            continue

        if in_string:
            if ch == "\n":
                flush()
                in_string = False
                escaped = False
                depth = 0
                line += 1
                index += 1
                continue
            mark()
            buffer.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            index += 1
            continue

        if in_raw:
            mark()
            buffer.append(ch)
            if ch == "`":
                in_raw = False
            index += 1
            continue

        if ch == '"':
            mark()
            in_string = True
            buffer.append(ch)
            index += 1
            continue

        if ch == "`":
            mark()
            in_raw = True
            buffer.append(ch)
            index += 1
            continue

        if ch == "#":
            in_comment = True
            index += 1
            continue

        if ch in "([{":
            mark()
            depth += 1
            buffer.append(ch)
            index += 1
            continue

        if ch in ")]}":
            mark()
            if depth > 0:
                depth -= 1
            buffer.append(ch)
            index += 1
            continue

        if ch == "\n":
            if depth == 0 or not _balance_ahead(text, index + 1, depth):
                flush()
                depth = 0
            else:
                buffer.append(ch)
            line += 1
            index += 1
            continue

        if not ch.isspace():
            mark()
        buffer.append(ch)
        index += 1

    flush()
    return result


_STATEMENTS_KEY = re.compile(r"^(\s*)statements\s*:\s*(.*)$")


def _yaml_scalar(raw: str) -> str:
    item = raw.strip()
    if not item or item.startswith("#"):
        return ""
    if item.startswith("|") or item.startswith(">"):
        return ""
    if len(item) >= 2 and item[0] == "'" and item[-1] == "'":
        return item[1:-1].replace("''", "'")
    if len(item) >= 2 and item[0] == '"' and item[-1] == '"':
        try:
            return _decode_string(item, 1, 1)
        except OttlSyntaxError:
            return item[1:-1]
    marker = item.find(" #")
    if marker != -1:
        item = item[:marker].rstrip()
    return item


def extract_collector_statements(text: str, start_line: int = 1) -> list[RawStatement]:
    """Best-effort extraction of ``processors.*.statements`` list items from YAML.

    This intentionally implements only the narrow, unambiguous YAML subset used
    by collector transform/attributes processors.  It never mutates the input.
    """
    lines = text.splitlines()
    result: list[RawStatement] = []
    index = 0
    while index < len(lines):
        match = _STATEMENTS_KEY.match(lines[index])
        if match is None:
            index += 1
            continue
        key_indent = len(match.group(1))
        index += 1
        while index < len(lines):
            raw_line = lines[index]
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                index += 1
                continue
            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if indent <= key_indent:
                break
            if stripped.startswith("- "):
                scalar = _yaml_scalar(stripped[2:])
                if scalar:
                    result.append(RawStatement(scalar, start_line + index))
            index += 1
    return result
