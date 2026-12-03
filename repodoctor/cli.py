"""Command-line interface for RepoDoctor."""

from __future__ import annotations

import argparse
import json
import sys

from repodoctor import __version__
from repodoctor.scanner import ScanReport, scan_repository


def format_report_text(report: ScanReport) -> str:
    """Render a human-readable summary of a ScanReport."""
    lines = [
        f"🩺 RepoDoctor v{__version__} — Health & Hygiene Report",
        f"Target:        {report.root}",
        f"Files scanned: {report.files_scanned}",
        f"Health score:  {report.score}/100",
        "─" * 55,
    ]

    if not report.findings:
        lines.append("✅ No issues found. Repository looks clean!")
        return "\n".join(lines)

    for finding in report.findings:
        loc = f"{finding.file}:{finding.line}" if finding.file and finding.line else (finding.file or "repo")
        lines.append(f"[{finding.severity.upper():<6s}] {finding.rule} @ {loc} — {finding.message}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for RepoDoctor."""
    parser = argparse.ArgumentParser(
        prog="repodoctor",
        description="🩺 RepoDoctor — Zero-dependency repository health, CI, and secret-hygiene scanner",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command")
    p_scan = subparsers.add_parser("scan", help="Audit a repository directory")
    p_scan.add_argument("path", nargs="?", default=".", help="Path to repository root (default: .)")
    p_scan.add_argument("--json", action="store_true", help="Emit JSON output")
    p_scan.add_argument("--strict", action="store_true", help="Exit 1 when high-severity findings exist")

    args = parser.parse_args(argv)
    if args.command != "scan":
        parser.print_help()
        return 0

    report = scan_repository(args.path)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_text(report))

    if args.strict and any(f.severity == "high" for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
