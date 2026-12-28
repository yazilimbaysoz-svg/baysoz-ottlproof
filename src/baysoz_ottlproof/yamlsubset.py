# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Deterministic, dependency-free YAML subset loader for OpenTelemetry Collector configs.

Attribution: Baysöz Labs <baysozlabs@proton.me>

Only the declarative subset used by collector configuration is accepted: nested
mappings, block and flow sequences, flow mappings, quoted/plain scalars and block
scalars. Anchors, aliases, custom tags and duplicate mapping keys are rejected so
that a CI gate can never be subverted by YAML indirection.
"""

from __future__ import annotations

from dataclasses import dataclass
import re

from .errors import OttlError

MAX_DEPTH = 64
MAX_LINES = 20000


class YamlError(OttlError):
    """Raised when a configuration is outside the supported safe YAML subset."""

    def __init__(self, message: str, line: int = 1) -> None:
        super().__init__("OTTL-CONFIG", message, line, 1)


@dataclass(frozen=True)
class _Line:
    indent: int
    text: str
    number: int


def _strip_comment(text: str, line_no: int) -> str:
    quote: str | None = None
    escaped = False
    for idx, char in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "#" and (idx == 0 or text[idx - 1].isspace()):
            return text[:idx].rstrip()
    if quote is not None:
        raise YamlError("unterminated quoted scalar", line_no)
    return text.rstrip()


def _tokenize_lines(source: str) -> list[_Line]:
    if len(source.splitlines()) > MAX_LINES:
        raise YamlError("configuration exceeds maximum line count")
    result: list[_Line] = []
    for number, raw in enumerate(source.splitlines(), 1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise YamlError("tabs are not permitted for indentation", number)
        stripped = _strip_comment(raw.strip(), number)
        if not stripped:
            continue
        if stripped[0] in ("&", "*", "!"):
            raise YamlError("YAML anchors, aliases and tags are forbidden", number)
        indent = len(raw) - len(raw.lstrip(" "))
        result.append(_Line(indent, stripped, number))
    return result


def _split_mapping_entry(text: str, line_no: int) -> tuple[str, str]:
    quote: str | None = None
    escaped = False
    for idx, char in enumerate(text):
        if quote is not None:
            if escaped:
                escaped = False
            elif char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == ":":
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip(), text[idx + 1 :].strip()
    raise YamlError("expected 'key: value' mapping entry", line_no)


_INT_RE = re.compile(r"^[+-]?[0-9]+$")
_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$")


def _scalar(text: str, line_no: int) -> object:
    text = text.strip()
    if not text:
        return None
    if text[0] == '"':
        return _parse_quoted(text, '"', line_no)
    if text[0] == "'":
        return _parse_quoted(text, "'", line_no)
    if text.startswith("[") and text.endswith("]"):
        return _parse_flow(text[1:-1], "]", line_no)
    if text.startswith("{") and text.endswith("}"):
        return _parse_flow(text[1:-1], "}", line_no)
    if text in ("null", "~", "Null", "NULL"):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if _INT_RE.fullmatch(text):
        return int(text)
    if _FLOW_BAD_CHARS.search(text):
        raise YamlError("unsupported flow syntax in plain scalar", line_no)
    if _FLOAT_RE.fullmatch(text):
        return float(text)
    return text


_FLOW_BAD_CHARS = re.compile(r"[\[\]{}]")


def _parse_quoted(text: str, quote: str, line_no: int) -> str:
    if len(text) < 2 or text[-1] != quote:
        raise YamlError("unterminated quoted scalar", line_no)
    body = text[1:-1]
    if quote == "'":
        return body.replace("''", "'")
    out: list[str] = []
    escaped = False
    escapes = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "/": "/"}
    for char in body:
        if escaped:
            if char not in escapes and char != "u":
                raise YamlError(f"unsupported escape sequence '\\{char}'", line_no)
            if char == "u":
                raise YamlError("unicode escapes are not supported", line_no)
            out.append(escapes[char])
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            out.append(char)
    if escaped:
        raise YamlError("dangling escape in quoted scalar", line_no)
    return "".join(out)


def _parse_flow(text: str, closing: str, line_no: int) -> object:
    items = _split_flow(text, line_no)
    if closing == "]":
        return [_scalar(item, line_no) for item in items if item.strip()]
    result: dict[str, object] = {}
    for item in items:
        if not item.strip():
            continue
        key, value = _split_mapping_entry(item, line_no)
        parsed_key = str(_scalar(key, line_no))
        if parsed_key in result:
            raise YamlError(f"duplicate mapping key '{parsed_key}'", line_no)
        result[parsed_key] = _scalar(value, line_no)
    return result


def _split_flow(text: str, line_no: int) -> list[str]:
    parts: list[str] = []
    quote: str | None = None
    escaped = False
    depth = 0
    current: list[str] = []
    for char in text:
        if quote is not None:
            current.append(char)
            if escaped:
                escaped = False
            elif char == "\\" and quote == '"':
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
            current.append(char)
        elif char in "[{":
            depth += 1
            current.append(char)
        elif char in "]}":
            depth -= 1
            if depth < 0:
                raise YamlError("unbalanced flow collection", line_no)
            current.append(char)
        elif char == "," and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    if depth != 0 or quote is not None:
        raise YamlError("unterminated flow collection", line_no)
    parts.append("".join(current))
    return parts


_BLOCK_SCALAR_RE = re.compile(r"^([|>])([+-]?[0-9]?)$")


def _block_scalar(
    lines: list[_Line], start: int, parent_indent: int, indicator: str
) -> tuple[str, int]:
    match = _BLOCK_SCALAR_RE.fullmatch(indicator)
    if match is None:
        raise YamlError("invalid block scalar header", lines[start].number)
    marker, suffix = match.group(1), match.group(2)
    chomp = "-" if "-" in suffix else ("+" if "+" in suffix else "")
    collected: list[tuple[int, str]] = []
    index = start
    while index < len(lines) and lines[index].indent > parent_indent:
        collected.append((lines[index].indent, lines[index].text))
        index += 1
    if not collected:
        return "", index
    body = [text for _, text in collected]
    if marker == "|":
        joined = "\n".join(body)
    else:
        joined = " ".join(
            segment.strip() if segment.strip() else "" for segment in body
        )
    if chomp == "-":
        return joined.rstrip("\n"), index
    if chomp == "+":
        return joined + "\n", index
    return joined + "\n", index


def _parse_node(lines: list[_Line], index: int, indent: int, depth: int) -> tuple[object, int]:
    if depth > MAX_DEPTH:
        raise YamlError("maximum nesting depth exceeded", lines[index].number)
    if lines[index].text.startswith("- ") or lines[index].text == "-":
        return _parse_sequence(lines, index, indent, depth)
    return _parse_mapping(lines, index, indent, depth)


def _parse_sequence(
    lines: list[_Line], index: int, indent: int, depth: int
) -> tuple[list[object], int]:
    result: list[object] = []
    while index < len(lines) and lines[index].indent == indent:
        line = lines[index]
        if not (line.text.startswith("- ") or line.text == "-"):
            break
        remainder = line.text[2:] if line.text.startswith("- ") else ""
        leading = len(remainder) - len(remainder.lstrip(" "))
        content_indent = indent + 2 + leading
        remainder = remainder.strip()
        block: list[_Line] = []
        index += 1
        if _BLOCK_SCALAR_RE.fullmatch(remainder):
            text, index = _block_scalar(lines, index, indent, remainder)
            result.append(text)
            continue
        if remainder:
            block.append(_Line(content_indent, remainder, line.number))
        while index < len(lines) and lines[index].indent > indent:
            block.append(lines[index])
            index += 1
        if not block:
            result.append(None)
        elif len(block) == 1 and not (
            block[0].text.startswith("- ") or block[0].text == "-"
        ):
            text = block[0].text
            if text[0] in ("'", '"', "[", "{"):
                result.append(_scalar(text, block[0].number))
                continue
            key, value = _split_mapping_entry_safe(text, block[0].number)
            if value == "":
                result.append(_scalar(text, block[0].number))
                continue
            result.append(_parse_mapping(block, 0, block[0].indent, depth + 1)[0])
        else:
            result.append(_parse_node(block, 0, block[0].indent, depth + 1)[0])
    return result, index


def _split_mapping_entry_safe(text: str, line_no: int) -> tuple[str, str]:
    try:
        return _split_mapping_entry(text, line_no)
    except YamlError:
        return text, ""


def _parse_mapping(
    lines: list[_Line], index: int, indent: int, depth: int
) -> tuple[dict[str, object], int]:
    if depth > MAX_DEPTH:
        raise YamlError("maximum nesting depth exceeded", lines[index].number)
    result: dict[str, object] = {}
    while index < len(lines) and lines[index].indent == indent:
        line = lines[index]
        if line.text.startswith("- ") or line.text == "-":
            break
        key, value = _split_mapping_entry(line.text, line.number)
        parsed_key = str(_scalar(key, line.number))
        if parsed_key in result:
            raise YamlError(f"duplicate mapping key '{parsed_key}'", line.number)
        index += 1
        if _BLOCK_SCALAR_RE.fullmatch(value):
            text, index = _block_scalar(lines, index, indent, value)
            result[parsed_key] = text
        elif not value:
            block: list[_Line] = []
            while index < len(lines) and lines[index].indent > indent:
                block.append(lines[index])
                index += 1
            if block:
                result[parsed_key] = _parse_node(block, 0, block[0].indent, depth + 1)[0]
            else:
                result[parsed_key] = None
        else:
            result[parsed_key] = _scalar(value, line.number)
    if index < len(lines) and lines[index].indent > indent:
        raise YamlError("unexpected indentation", lines[index].number)
    return result, index


def loads(source: str) -> dict[str, object]:
    """Parse a safe YAML mapping document into plain Python containers."""
    lines = _tokenize_lines(source)
    if not lines:
        raise YamlError("empty configuration")
    value, consumed = _parse_node(lines, 0, lines[0].indent, 0)
    if consumed != len(lines):
        raise YamlError("unparsed trailing content", lines[consumed].number)
    if not isinstance(value, dict):
        raise YamlError("configuration root must be a mapping")
    return value
