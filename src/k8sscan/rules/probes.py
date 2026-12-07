from __future__ import annotations

from k8sscan.model import Finding, Severity, Workload, make_finding


def check_probes(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        if not _present(container.readiness_probe):
            findings.append(
                make_finding(
                    workload.resource,
                    rule_id="missing-probes",
                    severity=Severity.medium,
                    container=container.name,
                    message="Container has no readinessProbe.",
                    fix=(
                        "Add a readinessProbe that hits a real ready endpoint, "
                        "such as an httpGet against the container port. "
                        "Traffic stays off the pod until the probe passes."
                    ),
                )
            )
        if not _present(container.liveness_probe):
            findings.append(
                make_finding(
                    workload.resource,
                    rule_id="missing-probes",
                    severity=Severity.medium,
                    container=container.name,
                    message="Container has no livenessProbe.",
                    fix=(
                        "Add a livenessProbe that detects a deadlocked process, "
                        "such as an httpGet or exec check. "
                        "The kubelet restarts the container when the probe fails."
                    ),
                )
            )
    return findings


def _present(value: object) -> bool:
    return isinstance(value, dict) and bool(value)
