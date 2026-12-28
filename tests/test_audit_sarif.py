# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""Audit engine, SARIF 2.1.0 and CI gate tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json

from baysoz_ottlproof.audit import audit_config
from baysoz_ottlproof.attribution import ATTRIBUTION, CONTACT, SARIF_SCHEMA, VENDOR
from baysoz_ottlproof.witnesses import witness_corpus

from .conftest import read_example


def test_hardened_example_passes_all_witnesses() -> None:
    result = audit_config(read_example("hardened.yaml"), "examples/hardened.yaml")
    assert result.findings == ()
    assert result.threshold_exceeded("critical") is False
    assert result.statistics["witnesses_evaluated"] == 26
    assert result.statistics["statements_errored"] == 0


def test_vulnerable_example_triggers_expected_rules_and_fails_gate() -> None:
    result = audit_config(read_example("vulnerable.yaml"), "examples/vulnerable.yaml")
    rules = {f.rule_id for f in result.findings}
    assert {
        "OTTL-REDACTION-BYPASS",
        "OTTL-FILTER-FAILOPEN",
        "OTTL-CONDITION-FALLTHROUGH",
        "OTTL-FUNCTION-CASE",
        "OTTL-DEPTH",
        "OTTL-SYNTAX",
        "OTTL-CARDINALITY",
    } <= rules
    assert result.threshold_exceeded("high") is True
    assert result.statistics["witnesses_dropped"] > 0


def test_audit_is_deterministic() -> None:
    source = read_example("vulnerable.yaml")
    first = audit_config(source, "examples/vulnerable.yaml")
    second = audit_config(source, "examples/vulnerable.yaml")
    assert json.dumps(first.to_dict(), sort_keys=True) == json.dumps(second.to_dict(), sort_keys=True)
    assert json.dumps(first.to_sarif(), sort_keys=True) == json.dumps(second.to_sarif(), sort_keys=True)


def test_sarif_2_1_0_structure_and_attribution() -> None:
    result = audit_config(read_example("vulnerable.yaml"), "examples/vulnerable.yaml")
    sarif = result.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == SARIF_SCHEMA
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["organization"] == VENDOR
    assert CONTACT in driver["properties"]["contact"]
    assert CONTACT in driver["properties"]["attribution"]
    assert driver["rules"]
    assert len(sarif["runs"][0]["results"]) == len(result.findings)
    for entry in sarif["runs"][0]["results"][:20]:
        assert entry["ruleId"]
        assert entry["level"] in ("error", "warning", "note")
        assert entry["message"]["text"]
        assert entry["partialFingerprints"]
        assert entry["locations"]


def test_findings_never_leak_raw_witness_values() -> None:
    result = audit_config(read_example("vulnerable.yaml"), "examples/vulnerable.yaml")
    serialized = json.dumps(result.to_dict(), ensure_ascii=False)
    serialized += json.dumps(result.to_sarif(), ensure_ascii=False)
    assert result.to_text().count(ATTRIBUTION) >= 1
    from baysoz_ottlproof import witnesses

    secrets = (
        witnesses.DECOY_A, witnesses.DECOY_B, witnesses.DECOY_C, witnesses.DECOY_D,
        witnesses.DECOY_E, witnesses.DECOY_F, witnesses.DECOY_G,
        witnesses.PII_EMAIL, witnesses.PII_PHONE, witnesses.PII_CARD,
    )
    for secret in secrets:
        assert secret not in serialized
        assert secret not in result.to_text()


def test_custom_witnesses_are_supported() -> None:
    custom = witness_corpus()[:1]
    result = audit_config(
        read_example("hardened.yaml"), "examples/hardened.yaml", custom
    )
    assert result.statistics["witnesses_evaluated"] == 1
    assert result.findings == ()


def test_malformed_config_produces_structured_error() -> None:
    result = audit_config("a: &x [1]\nb: *x\n")
    assert any(f.rule_id == "OTTL-CONFIG" for f in result.findings)
