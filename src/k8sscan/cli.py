from __future__ import annotations

import argparse
import sys

from k8sscan.engine import scan_paths
from k8sscan.model import Severity
from k8sscan.report import render


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="k8sscan",
        description="Scan Kubernetes manifests for common misconfigurations.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan YAML files or directories")
    scan.add_argument("paths", nargs="+", help="YAML files or directories to scan")
    scan.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="text prints findings for a person; json prints a list for CI (default: text)",
    )
    scan.add_argument(
        "--min-severity",
        choices=("low", "medium", "high", "critical"),
        default="low",
        help="drop findings below this severity (default: low)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return _exit_code(exc.code)

    result = scan_paths(args.paths, Severity.parse(args.min_severity))
    render(result, args.format)
    if result.errors:
        return 2
    if result.findings:
        return 1
    return 0


def _exit_code(code: object) -> int:
    if code is None or code == 0:
        return 0
    if isinstance(code, int):
        return code
    return 2


if __name__ == "__main__":
    sys.exit(main())
