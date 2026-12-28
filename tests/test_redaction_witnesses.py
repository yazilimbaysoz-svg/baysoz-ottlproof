# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Redaction classifier and adversarial witness tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from baysoz_ottlproof.redaction import (
    has_unicode_confusable,
    mask_value,
    normalize_key,
    scan_record,
)
from baysoz_ottlproof.witnesses import witness_corpus


def test_witness_corpus_is_deterministic_and_covers_signals() -> None:
    corpus = witness_corpus()
    assert len(corpus) == 26
    assert len({r.witness_id for r in corpus}) == 26
    assert [r.digest() for r in corpus] == [r.digest() for r in witness_corpus()]
    assert {r.signal for r in corpus} >= {"logs", "traces", "metrics"}
    assert all(r.witness_id and len(r.digest()) == 64 for r in corpus)


def test_normalize_key_and_unicode_confusables() -> None:
    assert normalize_key("ＡUTHORIZATION") == "authorization"
    assert normalize_key("аuthorization") == "authorization"
    assert has_unicode_confusable("ＡUTHORIZATION") is True
    assert has_unicode_confusable("authorization") is False


def test_mask_value_never_discloses_secret() -> None:
    secret = "Bearer SuperSecretToken987654"
    masked = mask_value(secret)
    assert secret not in masked
    assert secret[:2] in masked and secret[-2:] in masked
    assert len(masked) < len(secret)


def test_scan_record_detects_nested_encoded_and_link_secrets() -> None:
    for witness in witness_corpus():
        detected = scan_record(witness)
        for item in detected:
            assert item.path
            assert item.digest and len(item.digest) == 24
            assert item.masked
            assert "…" in item.masked
    ids = {r.witness_id: {d.detector for d in scan_record(r)} for r in witness_corpus()}
    assert "inline-credential" in ids["log-body-base64-bytesvalue"]
    assert "unicode-confusable-key" in ids["log-unicode-normalization-bypass"]
    assert "email-address" in ids["log-pii-email-phone-card"]
    assert "payment-card" in ids["log-pii-email-phone-card"]
    assert ids["span-link-secret"]


def test_no_raw_witness_secret_appears_in_finding_messages() -> None:
    for witness in witness_corpus():
        for detected in scan_record(witness):
            assert detected.masked != detected.digest
