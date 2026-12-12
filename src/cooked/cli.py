"""CLI entrypoint and exit-code policy evaluation for cooked."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

import requests
from rich.console import Console

from cooked import __version__
from cooked.engine import ScanReport, export_markdown, load_ignore_set, run_scan
from cooked.render import render_plain, report_to_dict
from cooked.tui import run_tui


def evaluate_exit_code(report: ScanReport, fail_on: str | None) -> int:
    """Evaluate CI/shell exit code (0 = pass, 2 = policy threshold triggered)."""
    has_kev = any(f.kev_cves for f in report.findings)
    patchable = [f for f in report.findings if f.fixed]

    if fail_on == "kev":
        return 2 if has_kev else 0
    if fail_on == "critical":
        return 2 if (has_kev or any(f.severity == "Critical" for f in patchable)) else 0
    if fail_on == "high":
        return 2 if (has_kev or any(f.severity in ("Critical", "High") for f in patchable)) else 0
    if fail_on == "warm":
        return 2 if report.verdict in ("WARM", "COOKED") else 0
    # "cooked" or None (default)
    return 2 if report.verdict == "COOKED" else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cooked",
        description="Am I Cooked? — Arch Linux vulnerability & CISA KEV/EPSS triage TUI",
    )
    parser.add_argument("--plain", action="store_true", help="Render static Rich table (no TUI)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output raw JSON")
    parser.add_argument(
        "--fail-on",
        choices=["kev", "critical", "high", "warm", "cooked"],
        default=None,
        help="Exit 2 when threshold is met (default: cooked)",
    )
    parser.add_argument("--refresh", action="store_true", help="Bypass 1h feed cache")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Use cached threat feeds only (allow stale cache)",
    )
    parser.add_argument(
        "--patchable",
        action="store_true",
        help="Show only findings with an upstream fix",
    )
    parser.add_argument(
        "--export",
        nargs="?",
        const="AUTO",
        default=None,
        metavar="PATH",
        help="Export Markdown triage report (optional path)",
    )
    parser.add_argument(
        "--deep", action="store_true", help="Include slow pacman -Qkk integrity check"
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="ID",
        help="Suppress AVG or CVE ID (repeatable)",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Compare against last scan in cache and tag [NEW] findings",
    )
    parser.add_argument(
        "--limit", type=int, default=15, help="Max CVE rows in --plain output (default: 15)"
    )
    parser.add_argument("--version", action="version", version=f"cooked {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.limit < 1:
        parser.error("--limit must be >= 1")

    use_tui = sys.stdout.isatty() and not args.plain and not args.as_json
    console = Console(stderr=args.as_json or use_tui)

    ignores = load_ignore_set(args.ignore)
    scan_kwargs: dict[str, object] = {}
    if ignores:
        scan_kwargs["ignores"] = ignores
    if args.diff:
        scan_kwargs["diff"] = True
    try:
        with console.status(
            "[bold cyan]Scanning local packages & threat feeds...[/bold cyan]",
            spinner="dots",
        ):
            report = run_scan(
                refresh=args.refresh,
                deep=args.deep,
                offline=args.offline,
                **scan_kwargs,  # type: ignore[arg-type]
            )
    except (requests.RequestException, ValueError, OSError, RuntimeError) as exc:
        print(f"cooked: scan failed: {exc}", file=sys.stderr)
        return 1

    output_report = (
        replace(report, findings=[f for f in report.findings if f.fixed])
        if args.patchable and not use_tui
        else report
    )

    if args.export is not None:
        try:
            out_path = export_markdown(
                output_report, None if args.export == "AUTO" else Path(args.export)
            )
            print(f"Exported: {out_path}", file=sys.stderr)
        except OSError as exc:
            print(f"cooked: export failed: {exc}", file=sys.stderr)
            return 1

    if args.as_json:
        print(json.dumps(report_to_dict(output_report), indent=2))
    elif use_tui:
        report = run_tui(
            report,
            deep=args.deep,
            offline=args.offline,
            initial_filter="PATCHABLE" if args.patchable else "ALL",
        )
    else:
        render_plain(console, output_report, limit=args.limit)

    return evaluate_exit_code(report, args.fail_on)
