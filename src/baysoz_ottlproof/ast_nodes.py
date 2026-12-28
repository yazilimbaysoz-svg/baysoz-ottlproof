# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Immutable AST nodes for the OTTL dialect understood by Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Union


@dataclass(frozen=True)
class Span:
    line: int
    col: int
    end_col: int


@dataclass(frozen=True)
class Literal:
    value: object
    span: Span


@dataclass(frozen=True)
class PathExpr:
    root: str
    segments: tuple[str | int, ...]
    span: Span


@dataclass(frozen=True)
class CallExpr:
    name: str
    args: tuple[Expr, ...]
    span: Span


@dataclass(frozen=True)
class ListExpr:
    items: tuple[Expr, ...]
    span: Span


@dataclass(frozen=True)
class MapExpr:
    entries: tuple[tuple[str, Expr], ...]
    span: Span


@dataclass(frozen=True)
class UnaryExpr:
    op: str
    operand: Expr
    span: Span


@dataclass(frozen=True)
class BinaryExpr:
    op: str
    left: Expr
    right: Expr
    span: Span


@dataclass(frozen=True)
class Statement:
    expr: Expr
    condition: Expr | None
    source: str
    span: Span


Expr = Union[Literal, PathExpr, CallExpr, ListExpr, MapExpr, UnaryExpr, BinaryExpr]


def format_path(path: PathExpr) -> str:
    """Render a path expression in canonical OTTL notation."""
    parts = [path.root]
    for segment in path.segments:
        if isinstance(segment, int):
            parts.append(f"[{segment}]")
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", segment):
            parts.append(f".{segment}")
        else:
            parts.append(f'["{segment}"]')
    return "".join(parts)
