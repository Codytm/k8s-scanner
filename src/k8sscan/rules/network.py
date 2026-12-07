from __future__ import annotations

from k8sscan.model import Finding, Resource, Severity, Workload, make_finding


def check_network_policies(
    resources: list[Resource],
    workloads: list[Workload],
) -> list[Finding]:
    covered = {resource.namespace for resource in resources if resource.kind == "NetworkPolicy"}
    by_namespace: dict[str, list[Workload]] = {}
    for workload in workloads:
        by_namespace.setdefault(workload.resource.namespace, []).append(workload)

    findings: list[Finding] = []
    for namespace in sorted(by_namespace):
        if namespace in covered:
            continue
        group = sorted(
            by_namespace[namespace],
            key=lambda item: (
                item.resource.path,
                item.resource.line or 0,
                item.resource.name,
            ),
        )
        resource = group[0].resource
        findings.append(
            make_finding(
                resource,
                rule_id="missing-network-policy",
                severity=Severity.medium,
                message=(
                    f"Namespace {namespace} has workloads but no NetworkPolicy "
                    "in the scanned files."
                ),
                fix=(
                    f"Add a NetworkPolicy in namespace {namespace} that selects these pods "
                    "and restricts ingress and egress."
                ),
            )
        )
    return findings
