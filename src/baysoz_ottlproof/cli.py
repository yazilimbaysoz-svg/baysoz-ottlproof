"""Command line interface for baysoz-ottlproof."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import PROJECT_NAME, PROJECT_URL, VENDOR, __version__
from .analyzer import AnalysisResult, Source, analyze_sources
from .config import extract_collector_statements, split_statements
from .contexts import CONTEXTS
from .report import render
from .rules import RULES, SEVERITY_ORDER

_DESCRIPTION = (
    "Offline OTTL static type, context and safety conformance oracle with "
    "deterministic SARIF CI gates."
)
_EPILOG = (
    "Baysöz Labs <baysozlabs@proton.me>\n"
    f"{PROJECT_URL}\n\n"
    "Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 usage or IO error."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=PROJECT_NAME,
        description=_DESCRIPTION,
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="OTTL text files or collector YAML files (use - for stdin)",
    )
    parser.add_argument(
        "--context",
        choices=("auto", *CONTEXTS),
        default="auto",
        help="signal context used to resolve paths (default: auto)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument("--output", metavar="FILE", help="write the report to FILE")
    parser.add_argument(
        "--statements",
        action="append",
        default=[],
        metavar="OTTL",
        help="analyze a single OTTL statement supplied on the command line (repeatable)",
    )
    parser.add_argument(
        "--min-severity",
        choices=("note", "warning", "error"),
        default="note",
        help="minimum severity included in the report (default: note)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("none", "note", "warning", "error"),
        default="error",
        help="exit non-zero when a finding at this severity is present (default: error)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the rule catalogue and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{PROJECT_NAME} {__version__} — {VENDOR}",
    )
    return parser


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _collect_sources(
    args: argparse.Namespace, parser: argparse.ArgumentParser
) -> list[Source] | None:
    sources: list[Source] = []
    for raw_path in args.paths:
        if raw_path == "-":
            data = sys.stdin.read()
            sources.append(Source(uri="<stdin>", statements=split_statements(data)))
            continue
        path = Path(raw_path)
        try:
            text = _read_text(path)
        except OSError as exc:
            print(f"{PROJECT_NAME}: cannot read {raw_path}: {exc}", file=sys.stderr)
            return None
        suffix = path.suffix.lower()
        if suffix in (".yaml", ".yml"):
            statements = extract_collector_statements(text)
        else:
            statements = split_statements(text)
        sources.append(Source(uri=raw_path, statements=statements))

    for index, statement in enumerate(args.statements):
        sources.append(
            Source(uri=f"<cli:{index + 1}>", statements=split_statements(statement))
        )

    if not sources:
        if sys.stdin.isatty():
            parser.print_usage(sys.stderr)
            print(
                f"{PROJECT_NAME}: error: no input; pass PATH, --statements, or pipe via stdin",
                file=sys.stderr,
            )
            return None
        data = sys.stdin.read()
        if not data.strip():
            print(f"{PROJECT_NAME}: error: stdin is empty", file=sys.stderr)
            return None
        sources.append(Source(uri="<stdin>", statements=split_statements(data)))
    return sources


def _print_rules() -> None:
    print(f"{PROJECT_NAME} {__version__} — {VENDOR}")
    print(f"{len(RULES)} OTTL conformance rules\n")
    for code in sorted(RULES):
        rule = RULES[code]
        print(f"{code}  {rule.severity:<7}  {rule.slug:<24}  {rule.title}")
        print(f"        {rule.description}")
    print()
    print(f"Reference: {PROJECT_URL}")


def _filtered(result: AnalysisResult, min_severity: str) -> AnalysisResult:
    threshold = SEVERITY_ORDER[min_severity]
    kept = [d for d in result.diagnostics if SEVERITY_ORDER[d.severity] >= threshold]
    return AnalysisResult(diagnostics=kept, files=result.files, statements=result.statements)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        _print_rules()
        return 0

    sources = _collect_sources(args, parser)
    if sources is None:
        return 2

    result = analyze_sources(sources, context=args.context)
    visible = _filtered(result, args.min_severity)
    output = render(visible, args.format)

    if args.output:
        try:
            Path(args.output).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"{PROJECT_NAME}: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)

    if args.fail_on == "none":
        return 0
    worst = result.worst()
    if worst is not None and SEVERITY_ORDER[worst] >= SEVERITY_ORDER[args.fail_on]:
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
