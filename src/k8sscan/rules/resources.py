from __future__ import annotations

from typing import Any

from k8sscan.model import Finding, Severity, Workload, make_finding

_KEYS = ("cpu", "memory")


def check_resources(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        missing = _missing_fields(container.resources)
        if not missing:
            continue
        listed = ", ".join(missing)
        findings.append(
            make_finding(
                workload.resource,
                rule_id="missing-resources",
                severity=Severity.medium,
                container=container.name,
                message=f"Container is missing resource settings: {listed}.",
                fix=(
                    "Set resources.requests and resources.limits for both cpu and memory "
                    "so the scheduler can place the pod and the kubelet can enforce its cap."
                ),
            )
        )
    return findings


def _missing_fields(resources: dict[str, Any]) -> list[str]:
    requests = resources.get("requests")
    limits = resources.get("limits")
    requests = requests if isinstance(requests, dict) else {}
    limits = limits if isinstance(limits, dict) else {}
    missing: list[str] = []
    for section, block in (("requests", requests), ("limits", limits)):
        for key in _KEYS:
            value = block.get(key)
            if value is None or value == "":
                missing.append(f"{section}.{key}")
    return missing
