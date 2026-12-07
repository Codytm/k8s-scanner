from __future__ import annotations

from k8sscan.loader import load_paths
from k8sscan.model import ParseError, Resource, ScanResult, Severity
from k8sscan.rules.images import check_images
from k8sscan.rules.network import check_network_policies
from k8sscan.rules.probes import check_probes
from k8sscan.rules.resources import check_resources
from k8sscan.rules.secrets import check_env_secrets, check_secret_manifests
from k8sscan.rules.security import (
    check_host_namespace,
    check_privileged,
    check_run_as_root,
)
from k8sscan.workload import extract_workload


def scan_paths(paths: list[str], min_severity: Severity) -> ScanResult:
    resources, errors = load_paths(paths)
    return scan_resources(resources, errors, min_severity)


def scan_resources(
    resources: list[Resource],
    errors: list[ParseError],
    min_severity: Severity,
) -> ScanResult:
    workloads = []
    for resource in resources:
        workload = extract_workload(resource)
        if workload is not None:
            workloads.append(workload)

    findings = []
    for workload in workloads:
        findings.extend(check_resources(workload))
        findings.extend(check_probes(workload))
        findings.extend(check_images(workload))
        findings.extend(check_run_as_root(workload))
        findings.extend(check_privileged(workload))
        findings.extend(check_host_namespace(workload))
        findings.extend(check_env_secrets(workload))
    findings.extend(check_secret_manifests(resources))
    findings.extend(check_network_policies(resources, workloads))
    findings = [finding for finding in findings if finding.severity >= min_severity]
    findings.sort(
        key=lambda finding: (
            finding.path,
            finding.line or 0,
            finding.rule_id,
            finding.container or "",
            finding.message,
        )
    )
    return ScanResult(findings=findings, errors=list(errors))
