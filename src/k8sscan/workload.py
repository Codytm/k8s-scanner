from __future__ import annotations

from typing import Any

from k8sscan.model import Container, Resource, Workload

WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "ReplicaSet",
    "CronJob",
}

_CONTAINER_KEYS = ("containers", "initContainers", "ephemeralContainers")


def extract_workload(resource: Resource) -> Workload | None:
    if resource.kind not in WORKLOAD_KINDS:
        return None
    spec = _pod_spec(resource)
    containers: list[Container] = []
    for key in _CONTAINER_KEYS:
        for item in _list(spec.get(key)):
            if not isinstance(item, dict):
                continue
            image = item.get("image")
            containers.append(
                Container(
                    name="" if item.get("name") is None else str(item.get("name")),
                    image=image if isinstance(image, str) else None,
                    resources=_dict(item.get("resources")),
                    readiness_probe=item.get("readinessProbe"),
                    liveness_probe=item.get("livenessProbe"),
                    security_context=_dict(item.get("securityContext")),
                    env=_list(item.get("env")),
                )
            )
    return Workload(
        resource=resource,
        containers=tuple(containers),
        pod_security_context=_dict(spec.get("securityContext")),
        host_network=spec.get("hostNetwork") is True,
        host_pid=spec.get("hostPID") is True,
        host_ipc=spec.get("hostIPC") is True,
    )


def _pod_spec(resource: Resource) -> dict[str, Any]:
    raw = resource.raw
    if resource.kind == "Pod":
        return _dict(raw.get("spec"))
    if resource.kind == "CronJob":
        spec = _dict(raw.get("spec"))
        job = _dict(spec.get("jobTemplate"))
        job_spec = _dict(job.get("spec"))
        template = _dict(job_spec.get("template"))
        return _dict(template.get("spec"))
    spec = _dict(raw.get("spec"))
    template = _dict(spec.get("template"))
    return _dict(template.get("spec"))


def _dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []
