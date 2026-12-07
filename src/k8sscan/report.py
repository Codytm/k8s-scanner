from __future__ import annotations

import json
import sys
from typing import TextIO

from k8sscan.model import Finding, ScanResult


def render(
    result: ScanResult,
    fmt: str,
    out: TextIO | None = None,
    err: TextIO | None = None,
) -> None:
    stdout = out or sys.stdout
    stderr = err or sys.stderr
    for error in result.errors:
        print(f"error: {error.path}: {error.message}", file=stderr)
    if fmt == "json":
        json.dump([finding.to_dict() for finding in result.findings], stdout, indent=2)
        stdout.write("\n")
        return
    text = format_text(result.findings)
    if text:
        print(text, file=stdout)


def format_text(findings: list[Finding]) -> str:
    blocks = []
    for finding in findings:
        location = finding.path if finding.line is None else f"{finding.path}:{finding.line}"
        lines = [
            f"[{finding.severity.name.upper()}] {finding.rule_id}",
            f"  file: {location}",
            f"  resource: {finding.kind}/{finding.namespace}/{finding.name}",
        ]
        if finding.container:
            lines.append(f"  container: {finding.container}")
        lines.append(f"  message: {finding.message}")
        lines.append(f"  fix: {finding.fix}")
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks)
