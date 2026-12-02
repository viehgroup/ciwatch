"""Command-line interface for ciwatch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from ciwatch import __version__
from ciwatch.git_forensics import hunt_git_tampering
from ciwatch.models import Finding, Severity
from ciwatch.reporting import format_html, format_json, format_sarif, format_text
from ciwatch.workflow_scanner import discover_workflows, scan_workflow_file

SEVERITY_ORDER: dict[str, int] = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def _emit_report(findings: list[Finding], args: argparse.Namespace) -> int:
    if args.format == "json":
        rendered = format_json(findings)
    elif args.format == "sarif":
        rendered = format_sarif(findings)
    elif args.format == "html":
        rendered = format_html(findings)
    else:
        rendered = format_text(findings)

    if args.out:
        Path(args.out).write_text(rendered, encoding="utf-8")
        print(f"Wrote {args.format.upper()} report to {args.out}")
    else:
        print(rendered)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity.value] >= threshold for f in findings):
            return 1
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    findings: list[Finding] = []

    if root.is_file():
        findings.extend(scan_workflow_file(root))
    elif root.is_dir():
        for wf in discover_workflows(root):
            findings.extend(scan_workflow_file(wf))
    else:
        print(f"Path not found: {root}", file=sys.stderr)
        return 2

    if args.hunt and root.is_dir():
        findings.extend(hunt_git_tampering(root, limit=args.limit))

    return _emit_report(findings, args)


def _cmd_hunt(args: argparse.Namespace) -> int:
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"Directory not found: {root}", file=sys.stderr)
        return 2
    findings = hunt_git_tampering(root, limit=args.limit)
    return _emit_report(findings, args)


def build_parser() -> argparse.ArgumentParser:
    """Construct CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ciwatch",
        description="GitHub Actions & CI/CD Security Auditor and Tampering Forensics by VIEH Security.",
    )
    parser.add_argument("--version", action="version", version=f"ciwatch {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_scan = sub.add_parser("scan", help="Audit .github/workflows/*.yml files (and optionally git history).")
    p_scan.add_argument("path", nargs="?", default=".", help="Repository root or workflow file.")
    p_scan.add_argument("--hunt", action="store_true", help="Also run git history tampering forensics.")
    p_scan.add_argument("--limit", type=int, default=100, help="Max commits to inspect with --hunt.")
    p_scan.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    p_scan.add_argument("--out", default=None, help="Write report to file instead of stdout.")
    p_scan.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Exit non-zero if findings meet or exceed this severity.",
    )
    p_scan.set_defaults(func=_cmd_scan)

    p_hunt = sub.add_parser("hunt", help="Hunt git history for wfx-style reverted CI secret stealers.")
    p_hunt.add_argument("path", nargs="?", default=".", help="Git repository root.")
    p_hunt.add_argument("--limit", type=int, default=100, help="Max commits to inspect.")
    p_hunt.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    p_hunt.add_argument("--out", default=None, help="Write report to file instead of stdout.")
    p_hunt.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info"),
        default=None,
        help="Exit non-zero if findings meet or exceed this severity.",
    )
    p_hunt.set_defaults(func=_cmd_hunt)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
