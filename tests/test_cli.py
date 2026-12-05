import io
import json
import sys
from pathlib import Path

import pytest

from baysoz_ottlproof.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def test_version_attribution(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output
    assert "1.0.0" in output


def test_help_attribution(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "usage:" in output
    assert "Baysöz Labs" in output
    assert "baysozlabs@proton.me" in output


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    output = capsys.readouterr().out
    assert "OTTL001" in output
    assert "OTTL021" in output
    assert "Baysöz Labs" in output


def test_clean_file_exit_zero(capsys):
    assert main([str(FIXTURES / "clean.ottl")]) == 0
    assert "PASS" in capsys.readouterr().out


def test_adversarial_file_exit_one(capsys):
    assert main([str(FIXTURES / "adversarial.ottl")]) == 1
    output = capsys.readouterr().out
    assert "OTTL001" in output
    assert "Baysöz Labs" in output


def test_json_format(capsys):
    assert main([str(FIXTURES / "adversarial.ottl"), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["tool"]["vendor"]["email"] == "baysozlabs@proton.me"
    assert payload["summary"]["errors"] > 0


def test_sarif_format(capsys):
    assert main([str(FIXTURES / "adversarial.ottl"), "--format", "sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"]


def test_statements_flag(capsys):
    code = main(["--statements", 'set(log.attributes["x"], "y")'])
    assert code == 0
    assert "PASS" in capsys.readouterr().out


def test_fail_on_none(capsys):
    code = main(
        ["--statements", 'frobnicate(log.attributes["x"])', "--fail-on", "none"]
    )
    assert code == 0
    assert "OTTL001" in capsys.readouterr().out


def test_min_severity_filters_warning(capsys):
    code = main(
        [
            "--statements",
            'set(log.attributes["x"], "1") where false',
            "--min-severity",
            "error",
        ]
    )
    assert code == 0
    assert "OTTL017" not in capsys.readouterr().out


def test_output_file(tmp_path, capsys):
    target = tmp_path / "report.txt"
    code = main(
        [
            "--statements",
            'set(log.attributes["x"], "y")',
            "--output",
            str(target),
        ]
    )
    assert code == 0
    assert "PASS" in target.read_text(encoding="utf-8")
    assert capsys.readouterr().out == ""


def test_collector_yaml(tmp_path, capsys):
    target = tmp_path / "collector.yaml"
    target.write_text((FIXTURES / "collector.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    assert main([str(target)]) == 0
    assert "PASS" in capsys.readouterr().out


def test_missing_file(capsys):
    assert main(["/nonexistent/path.ottl"]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_stdin_pipe(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('set(log.attributes["x"], "y")'))
    assert main([]) == 0
    assert "PASS" in capsys.readouterr().out


def test_stdin_dash(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO('set(log.attributes["x"], "y")'))
    assert main(["-"]) == 0
    assert "PASS" in capsys.readouterr().out


def test_empty_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("   \n"))
    assert main([]) == 2
    assert "stdin is empty" in capsys.readouterr().err


def test_no_input_on_tty(monkeypatch, capsys):
    class Tty(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr(sys, "stdin", Tty(""))
    assert main([]) == 2
    assert "no input" in capsys.readouterr().err


def test_deterministic_output(capsys):
    main([str(FIXTURES / "adversarial.ottl"), "--format", "json"])
    first = capsys.readouterr().out
    main([str(FIXTURES / "adversarial.ottl"), "--format", "json"])
    second = capsys.readouterr().out
    assert first == second
