from __future__ import annotations

import re

from k8sscan.model import Finding, Resource, Severity, Workload, make_finding

# Match secret-like env names without flagging words that merely contain them,
# such as "tokenizer".
_SECRET_NAME = re.compile(
    r"(^|[^A-Za-z])(password|passwd|secret|token|api[_-]?key|private[_-]?key)([^A-Za-z]|$)",
    re.IGNORECASE,
)


def check_env_secrets(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        for entry in container.env:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            if not isinstance(name, str) or not _SECRET_NAME.search(name):
                continue
            if "value" not in entry:
                continue
            findings.append(
                make_finding(
                    workload.resource,
                    rule_id="hardcoded-secret",
                    severity=Severity.critical,
                    container=container.name,
                    message=(
                        f"Container sets environment variable {name} to a plaintext value."
                    ),
                    fix=(
                        f"Remove the plaintext value for {name} and set it with "
                        "env.valueFrom from a Secret or an external secret store."
                    ),
                )
            )
    return findings


def check_secret_manifests(resources: list[Resource]) -> list[Finding]:
    findings: list[Finding] = []
    for resource in resources:
        if resource.kind != "Secret":
            continue
        present = [
            key
            for key in ("data", "stringData")
            if isinstance(resource.raw.get(key), dict) and resource.raw.get(key)
        ]
        if not present:
            continue
        fields = " and ".join(present)
        findings.append(
            make_finding(
                resource,
                rule_id="hardcoded-secret",
                severity=Severity.critical,
                message=(
                    f"Secret manifest includes {fields}. "
                    "Committed secret values can leak through git history."
                ),
                fix=(
                    "Remove data and stringData from the manifest and create the Secret "
                    "from a sealed secret, an external secret, or the CI secret store."
                ),
            )
        )
    return findings
