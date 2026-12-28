# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Offline OpenTelemetry Transformation Language (OTTL) conformance and adversarial-witness oracle.

Attribution: Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .attribution import ATTRIBUTION, CONTACT, VENDOR, VERSION

__version__ = VERSION
__author__ = f"{VENDOR} <{CONTACT}>"

__all__ = ["__author__", "__version__", "ATTRIBUTION", "CONTACT", "VENDOR"]
