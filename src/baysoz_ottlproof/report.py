"""Rendering backends: human text, JSON and SARIF 2.1.0."""

from __future__ import annotations

import json

from . import PROJECT_NAME, PROJECT_URL, VENDOR, __email__, __version__
from .analyzer import AnalysisResult, Diagnostic
from .rules import RULES

_SARIF_LEVEL = {"error": "error", "warning": "warning", "note": "note"}


def summary_line(result: AnalysisResult) -> str:
    counts = result.counts()
    return (
        f"Analyzed {result.statements} statement(s) across {result.files} file(s): "
        f"{counts['error']} error(s), {counts['warning']} warning(s), {counts['note']} note(s)"
    )


def render_text(result: AnalysisResult) -> str:
    lines = [f"{PROJECT_NAME} {__version__} — {VENDOR}", summary_line(result)]
    if not result.diagnostics:
        lines.append("")
        lines.append("PASS: no OTTL conformance findings.")
        return "\n".join(lines) + "\n"

    for diagnostic in result.diagnostics:
        rule = RULES[diagnostic.rule]
        lines.append("")
        lines.append(
            f"{diagnostic.uri}:{diagnostic.line}:{diagnostic.col}: "
            f"{diagnostic.severity} [{diagnostic.rule}] {rule.title}"
        )
        lines.append(f"  {diagnostic.message}")
        snippet_lines = diagnostic.statement.splitlines() or [""]
        first = snippet_lines[0]
        lines.append(f"  {diagnostic.line} | {first}")
        if len(snippet_lines) == 1 and diagnostic.col >= 1:
            caret_col = min(diagnostic.col, len(first) + 1)
            width = max(1, diagnostic.end_col - diagnostic.col)
            if diagnostic.end_line != diagnostic.line:
                width = max(1, len(first) - caret_col + 1)
            gutter = " " * (len(str(diagnostic.line)) + 3)
            lines.append("  " + gutter + " " * (caret_col - 1) + "^" * width)
        lines.append(f"  help: {diagnostic.help}")
    return "\n".join(lines) + "\n"


def _diagnostic_dict(diagnostic: Diagnostic) -> dict:
    rule = RULES[diagnostic.rule]
    return {
        "rule": diagnostic.rule,
        "slug": rule.slug,
        "severity": diagnostic.severity,
        "title": rule.title,
        "message": diagnostic.message,
        "uri": diagnostic.uri,
        "location": {
            "line": diagnostic.line,
            "column": diagnostic.col,
            "endLine": diagnostic.end_line,
            "endColumn": diagnostic.end_col,
        },
        "context": diagnostic.context,
        "statement": diagnostic.statement,
        "help": diagnostic.help,
    }


def render_json(result: AnalysisResult) -> str:
    counts = result.counts()
    worst = result.worst()
    status = "pass" if worst is None else ("fail" if worst == "error" else "warn")
    payload = {
        "tool": {
            "name": PROJECT_NAME,
            "version": __version__,
            "vendor": {"name": "Baysöz Labs", "email": __email__},
            "homepage": PROJECT_URL,
        },
        "summary": {
            "files": result.files,
            "statements": result.statements,
            "errors": counts["error"],
            "warnings": counts["warning"],
            "notes": counts["note"],
            "total": len(result.diagnostics),
            "status": status,
        },
        "diagnostics": [_diagnostic_dict(diagnostic) for diagnostic in result.diagnostics],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def _sarif_rules(diagnostics: list[Diagnostic]) -> list[dict]:
    seen: dict[str, dict] = {}
    for diagnostic in diagnostics:
        if diagnostic.rule in seen:
            continue
        rule = RULES[diagnostic.rule]
        seen[diagnostic.rule] = {
            "id": rule.code,
            "name": "".join(part.capitalize() for part in rule.slug.split("-")),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {"text": rule.help},
            "helpUri": f"{PROJECT_URL}#{rule.slug}",
            "defaultConfiguration": {"level": _SARIF_LEVEL[rule.severity]},
            "properties": {"tags": list(rule.tags)},
        }
    return [seen[key] for key in sorted(seen)]


def _sarif_result(diagnostic: Diagnostic) -> dict:
    rule = RULES[diagnostic.rule]
    return {
        "ruleId": rule.code,
        "ruleIndex": None,
        "level": _SARIF_LEVEL[diagnostic.severity],
        "message": {"text": diagnostic.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": diagnostic.uri},
                    "region": {
                        "startLine": diagnostic.line,
                        "startColumn": diagnostic.col,
                        "endLine": diagnostic.end_line,
                        "endColumn": diagnostic.end_col,
                    },
                }
            }
        ],
        "partialFingerprints": {
            "baysozOttlProof/v1": (
                f"{diagnostic.rule}:{diagnostic.uri}:{diagnostic.line}:{diagnostic.col}"
            )
        },
        "properties": {
            "context": diagnostic.context,
            "statement": diagnostic.statement,
        },
    }


def render_sarif(result: AnalysisResult) -> str:
    rules = _sarif_rules(result.diagnostics)
    index_by_id = {rule["id"]: index for index, rule in enumerate(rules)}
    sarif_results = []
    for diagnostic in result.diagnostics:
        entry = _sarif_result(diagnostic)
        entry["ruleIndex"] = index_by_id[diagnostic.rule]
        sarif_results.append(entry)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT_NAME,
                        "fullName": "Baysöz Labs OTTL static conformance oracle",
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "organization": "Baysöz Labs",
                        "rules": rules,
                    }
                },
                "automationDetails": {"id": f"{PROJECT_NAME}/"},
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render(result: AnalysisResult, fmt: str) -> str:
    if fmt == "text":
        return render_text(result)
    if fmt == "json":
        return render_json(result)
    if fmt == "sarif":
        return render_sarif(result)
    raise ValueError(f"unknown output format {fmt!r}")
