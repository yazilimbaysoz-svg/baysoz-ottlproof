# Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>
# SPDX-License-Identifier: MIT
"""CLI, attribution and project hygiene tests — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys

from baysoz_ottlproof.attribution import ATTRIBUTION, CONTACT, VENDOR

from .conftest import ROOT


def cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "baysoz_ottlproof", *args],
        capture_output=True,
        text=True,
        check=False,
        cwd=ROOT,
    )


def test_version_and_help_show_attribution() -> None:
    version = cli("--version")
    assert version.returncode == 0
    assert version.stdout.strip() == ATTRIBUTION
    for invocation in [("--help",), ("audit", "--help"), ("explain", "--help")]:
        result = cli(*invocation)
        assert result.returncode == 0
        assert VENDOR in result.stdout
        assert CONTACT in result.stdout


def test_audit_cli_exit_codes_and_json_output() -> None:
    vulnerable = cli("audit", "--config", "examples/vulnerable.yaml", "--format", "json")
    assert vulnerable.returncode == 1
    payload = json.loads(vulnerable.stdout)
    assert payload["summary"]["findings"] > 0
    assert payload["attribution"] == ATTRIBUTION
    hardened = cli("audit", "--config", "examples/hardened.yaml", "--format", "sarif")
    assert hardened.returncode == 0
    sarif = json.loads(hardened.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


def test_audit_fail_on_none_and_output_file(tmp_path: Path) -> None:
    target = tmp_path / "report.json"
    result = cli(
        "audit", "--config", "examples/vulnerable.yaml",
        "--format", "json", "--fail-on", "none", "--output", str(target),
    )
    assert result.returncode == 0
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["findings"] > 0


def test_explain_witnesses_and_rules_subcommands(tmp_path: Path) -> None:
    explained = cli("explain", "--statement", 'set(attributes["safe"], true)')
    assert explained.returncode == 0
    assert json.loads(explained.stdout)["status"] == "applied"
    broken = cli("explain", "--statement", 'set(attributes["x"], MissingFunc(1))')
    assert broken.returncode == 1
    assert json.loads(broken.stdout)["error_code"] == "OTTL-FUNCTION"

    witness_path = tmp_path / "witnesses.json"
    emitted = cli("witnesses", "--output", str(witness_path))
    assert emitted.returncode == 0
    corpus = json.loads(witness_path.read_text(encoding="utf-8"))
    assert corpus["count"] == 26
    assert corpus["attribution"] == ATTRIBUTION

    assert cli("audit", "--config", "examples/hardened.yaml", "--witnesses", str(witness_path)).returncode == 2
    custom = tmp_path / "custom.json"
    custom.write_text(
        json.dumps([
            {
                "witness_id": "custom-clean",
                "signal": "logs",
                "attributes": {"service.name": "api"},
                "body": "ok",
            }
        ]),
        encoding="utf-8",
    )
    assert cli("audit", "--config", "examples/hardened.yaml", "--witnesses", str(custom)).returncode == 0

    catalog = cli("rules", "--format", "json")
    assert catalog.returncode == 0
    assert len(json.loads(catalog.stdout)["rules"]) == 24


def test_all_public_files_attribute_baysöz_labs() -> None:
    required = [
        "README.md", "LICENSE", "pyproject.toml", "CHANGELOG.md", "PLAN.md",
        "SECURITY.md", "docs/MARKET_RESEARCH.md", "docs/ARCHITECTURE.md",
        ".github/workflows/ci.yml",
    ]
    required += sorted(str(p.relative_to(ROOT)) for p in (ROOT / "src").rglob("*.py"))
    required += sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests").rglob("*.py"))
    required += sorted(str(p.relative_to(ROOT)) for p in (ROOT / "examples").rglob("*.yaml"))
    for rel in required:
        content = (ROOT / rel).read_text(encoding="utf-8")
        assert VENDOR in content, rel
        assert CONTACT in content, rel
        assert ("Hold" + "ing") not in content and ("Cor" + "p") not in content, rel


def test_no_stub_placeholders_in_tooling() -> None:
    for path in [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *(ROOT / "src").rglob("*.py")]:
        content = path.read_text(encoding="utf-8")
        assert "PENDING_CAPTURE" not in content, path
        assert "TODO" not in content, path
