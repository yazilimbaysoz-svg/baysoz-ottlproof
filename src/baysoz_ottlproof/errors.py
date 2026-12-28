# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Shared error types and deterministic limits for Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

MAX_PAREN_DEPTH = 24
MAX_AST_DEPTH = 48
MAX_TOKENS = 4096
MAX_SOURCE_LENGTH = 16384
MAX_ITERATIONS = 256
MAX_STRING_LENGTH = 65536


class OttlError(Exception):
    """Structured diagnostic with a stable rule code and source location."""

    def __init__(
        self,
        code: str,
        message: str,
        line: int = 1,
        col: int = 1,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.line = line
        self.col = col

    def as_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "message": self.message,
            "line": self.line,
            "column": self.col,
        }
