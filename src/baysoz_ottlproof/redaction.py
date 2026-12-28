# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Sensitive-data classification and masking oracle for Baysöz Labs <baysozlabs@proton.me>.

Attribution: Baysöz Labs <baysozlabs@proton.me>

Detects secrets and PII across nested attribute maps, free-text log bodies,
JSON-in-body payloads, OTLP bytesValue base64 fields and span link attributes.
Detected values are never echoed verbatim into reports.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re
import unicodedata
from typing import Any

from .evaluator import TelemetryRecord

_SECRET_KEY_TERMS = (
    "authorization",
    "apikey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "token",
    "secret",
    "password",
    "passwd",
    "cookie",
    "privatekey",
    "credential",
    "sessionid",
    "bearer",
)
_PII_KEY_TERMS = (
    "email",
    "phone",
    "cardnumber",
    "creditcard",
    "ssn",
    "iban",
    "passport",
    "dateofbirth",
    "dob",
    "firstname",
    "lastname",
)
_PREFIXES = (
    "http.request.header.",
    "http.response.header.",
    "request.headers.",
    "response.headers.",
)
_CONFUSABLE = str.maketrans(
    {"а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "і": "i", "ѕ": "s", "һ": "h"}
)
_CANONICAL_KEY_RE = re.compile(r"[^a-z0-9]")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_GH_TOKEN_RE = re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")
_AWS_KEY_RE = re.compile(r"AKIA[0-9A-Z]{16}")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_.~+/-]{12,}={0,2}")
_KV_SECRET_RE = re.compile(
    r"(?i)\b(?:authorization|bearer|token|api[_-]?key|password|passwd|secret|cookie)"
    r"\s*[:=]\s*[\"']?([A-Za-z0-9_.~+/=@{}-]{8,})"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"\+\d{1,3}[-.\s]?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){13,16}\b")
_MAX_DECODED = 65536
_MAX_DEPTH = 12
_MAX_VALUES = 512


@dataclass(frozen=True)
class DetectedSensitive:
    path: str
    kind: str
    detector: str
    encoding: str
    digest: str
    masked: str


def normalize_key(key: str) -> str:
    """Apply NFKC, confusable folding and header-prefix stripping to an attribute key."""
    text = unicodedata.normalize("NFKC", key).translate(_CONFUSABLE).casefold()
    for prefix in _PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    if text.startswith("x-"):
        text = text[2:]
    return _CANONICAL_KEY_RE.sub("", text)


def has_unicode_confusable(key: str) -> bool:
    folded = unicodedata.normalize("NFKC", key).translate(_CONFUSABLE)
    return folded != key and normalize_key(key) != _CANONICAL_KEY_RE.sub("", key.casefold())


def mask_value(value: str) -> str:
    if len(value) <= 8:
        return "[REDACTED]"
    return f"{value[:2]}…{value[-2:]} (len={len(value)})"


def _digest(path: str, value: str) -> str:
    return hashlib.sha256(f"{path}\x00{value}".encode("utf-8", "replace")).hexdigest()[:24]


def _key_class(key: str) -> str | None:
    normalized = normalize_key(key)
    if any(term in normalized for term in _SECRET_KEY_TERMS):
        return "secret"
    if any(term in normalized for term in _PII_KEY_TERMS):
        return "pii"
    return None


def _value_class(text: str) -> tuple[str, str] | None:
    if _PRIVATE_KEY_RE.search(text) or _JWT_RE.search(text) or _GH_TOKEN_RE.search(text):
        return "secret", "token-signature"
    if _AWS_KEY_RE.search(text):
        return "secret", "aws-access-key"
    if _BEARER_RE.search(text) or _KV_SECRET_RE.search(text):
        return "secret", "inline-credential"
    if _EMAIL_RE.search(text):
        return "pii", "email-address"
    if _PHONE_RE.search(text):
        return "pii", "phone-number"
    if _CARD_RE.search(text):
        return "pii", "payment-card"
    return None


def _decode_bytes_value(text: str) -> str | None:
    try:
        decoded = base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(decoded) > _MAX_DECODED:
        return None
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None


class _Scanner:
    def __init__(self) -> None:
        self._found: dict[tuple[str, str, str], DetectedSensitive] = {}

    def add(self, path: str, kind: str, detector: str, encoding: str, evidence: str) -> None:
        digest = _digest(path, evidence)
        key = (path, kind, digest)
        self._found[key] = DetectedSensitive(
            path=path,
            kind=kind,
            detector=detector,
            encoding=encoding,
            digest=digest,
            masked=mask_value(evidence),
        )

    def check_scalar(self, path: str, key: str | None, value: str, encoding: str) -> None:
        classified = _key_class(key) if key is not None else None
        if classified is not None:
            detector = "unicode-confusable-key" if has_unicode_confusable(key or "") else "sensitive-key"
            self.add(path, classified, detector, encoding, value)
        value_class = _value_class(value)
        if value_class is not None:
            kind, detector = value_class
            self.add(path, kind, detector, encoding, value)
        if key is not None and has_unicode_confusable(key) and classified is None:
            if normalize_key(key) and any(
                term in normalize_key(key) for term in _SECRET_KEY_TERMS + _PII_KEY_TERMS
            ):
                self.add(path, "secret", "unicode-confusable-key", "unicode", value)

    def walk(self, value: Any, path: str, depth: int = 0) -> None:
        if depth > _MAX_DEPTH or len(self._found) >= _MAX_VALUES:
            return
        if isinstance(value, dict):
            if set(value) == {"bytesValue"} and isinstance(value["bytesValue"], str):
                decoded = _decode_bytes_value(value["bytesValue"])
                if decoded is not None:
                    self.check_scalar(f"{path}[\"bytesValue\"]", None, decoded, "base64")
                    self._walk_text_as_json(decoded, f"{path}[\"bytesValue\"]", depth + 1)
                return
            for key, child in value.items():
                if not isinstance(key, str):
                    continue
                child_path = f'{path}["{key}"]'
                if isinstance(child, (dict, list)):
                    self.walk(child, child_path, depth + 1)
                elif isinstance(child, str):
                    self.check_scalar(child_path, key, child, "plain")
                    self._walk_text_as_json(child, child_path, depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                self.walk(child, f"{path}[{index}]", depth + 1)
        elif isinstance(value, str):
            self.check_scalar(path, None, value, "text")

    def _walk_text_as_json(self, text: str, path: str, depth: int) -> None:
        if "{" not in text or "}" not in text or len(text) > _MAX_DECODED:
            return
        try:
            parsed = json.loads(text)
        except ValueError:
            return
        if isinstance(parsed, dict):
            self.walk(parsed, f"{path}(json)", depth + 1)


def scan_record(record: TelemetryRecord) -> tuple[DetectedSensitive, ...]:
    """Return all sensitive slots in a telemetry record with safe, non-reversible digests."""
    scanner = _Scanner()
    scanner.walk(record.resource, "resource")
    scanner.walk(record.attributes, "attributes")
    scanner.walk(record.body, "body")
    scanner.walk(record.links, "links")
    return tuple(
        sorted(scanner._found.values(), key=lambda item: (item.path, item.kind, item.digest))
    )
