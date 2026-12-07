from __future__ import annotations

from k8sscan.model import Container, Finding, Severity, Workload, make_finding

# Fields Kubernetes copies from the pod securityContext onto each container.
_POD_SECURITY_KEYS = {"runAsUser", "runAsNonRoot", "runAsGroup", "fsGroup"}

_HOST_FIELDS = (
    ("hostNetwork", "host_network", "the host network namespace"),
    ("hostPID", "host_pid", "the host process namespace"),
    ("hostIPC", "host_ipc", "the host IPC namespace"),
)


def check_run_as_root(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        message = _root_message(workload, container)
        if message is None:
            continue
        findings.append(
            make_finding(
                workload.resource,
                rule_id="run-as-root",
                severity=Severity.high,
                container=container.name,
                message=message,
                fix=(
                    "Set securityContext.runAsNonRoot: true and securityContext.runAsUser "
                    "to a non-zero UID, for example 1000."
                ),
            )
        )
    return findings


def check_privileged(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        context = container.security_context
        if context.get("privileged") is True:
            findings.append(
                make_finding(
                    workload.resource,
                    rule_id="privileged-container",
                    severity=Severity.high,
                    container=container.name,
                    message="Container sets privileged: true, which grants full access to the host.",
                    fix=(
                        "Set securityContext.privileged: false and drop the capabilities "
                        "the process does not need."
                    ),
                )
            )
        escalation = context.get("allowPrivilegeEscalation")
        if escalation is not False:
            if escalation is True:
                message = (
                    "Container sets allowPrivilegeEscalation: true, so a process can gain "
                    "more privileges than its parent."
                )
            else:
                message = (
                    "Container does not set allowPrivilegeEscalation: false, so a process "
                    "can gain more privileges than its parent."
                )
            findings.append(
                make_finding(
                    workload.resource,
                    rule_id="privileged-container",
                    severity=Severity.high,
                    container=container.name,
                    message=message,
                    fix="Set securityContext.allowPrivilegeEscalation: false.",
                )
            )
    return findings


def check_host_namespace(workload: Workload) -> list[Finding]:
    enabled = [name for name, attr, _reason in _HOST_FIELDS if getattr(workload, attr)]
    if not enabled:
        return []
    reasons = [reason for name, attr, reason in _HOST_FIELDS if name in enabled]
    shared = _join(reasons)
    fields = ", ".join(enabled)
    return [
        make_finding(
            workload.resource,
            rule_id="host-namespace",
            severity=Severity.high,
            message=(
                f"Pod sets {fields}, which shares {shared} with the container."
            ),
            fix=(
                f"Remove {fields} unless the pod specifically needs that host access, "
                "and document the exception."
            ),
        )
    ]


def effective_security(workload: Workload, container: Container) -> dict:
    merged = {
        key: value
        for key, value in workload.pod_security_context.items()
        if key in _POD_SECURITY_KEYS
    }
    merged.update(container.security_context)
    return merged


def _root_message(workload: Workload, container: Container) -> str | None:
    context = effective_security(workload, container)
    run_as_user = context.get("runAsUser")
    run_as_non_root = context.get("runAsNonRoot")
    if run_as_user == 0:
        return "Container sets runAsUser to 0, so the process runs as root."
    if run_as_non_root is False:
        return "Container sets runAsNonRoot to false, so the process may run as root."
    non_zero_user = (
        isinstance(run_as_user, int)
        and not isinstance(run_as_user, bool)
        and run_as_user > 0
    )
    if run_as_non_root is True or non_zero_user:
        return None
    return (
        "Container does not set runAsNonRoot: true or a non-zero runAsUser, "
        "so it may run as root."
    )


def _join(parts: list[str]) -> str:
    if len(parts) == 1:
        return parts[0]
    if len(parts) == 2:
        return f"{parts[0]} and {parts[1]}"
    return ", ".join(parts[:-1]) + f", and {parts[-1]}"
