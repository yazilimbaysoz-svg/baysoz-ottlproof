# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Shared attribution metadata for Baysöz Labs tooling."""

from __future__ import annotations

VENDOR = "Baysöz Labs"
CONTACT = "baysozlabs@proton.me"
PRODUCT = "baysoz-ottlproof"
VERSION = "1.0.0"
ATTRIBUTION = f"{PRODUCT} {VERSION} — {VENDOR} <{CONTACT}>"
COPYRIGHT = f"Copyright (c) 2026 {VENDOR} <{CONTACT}>"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
ORGANIZATION = "yazilimbaysoz-svg"

__all__ = [
    "ATTRIBUTION",
    "CONTACT",
    "COPYRIGHT",
    "ORGANIZATION",
    "PRODUCT",
    "SARIF_SCHEMA",
    "VENDOR",
    "VERSION",
]
