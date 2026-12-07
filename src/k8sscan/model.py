from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    low = 1
    medium = 2
    high = 3
    critical = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.lower()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {value}") from exc

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class Resource:
    api_version: str
    kind: str
    name: str
    namespace: str
    raw: dict[str, Any]
    path: str
    line: int | None


@dataclass(frozen=True)
class Container:
    name: str
    image: str | None
    resources: dict[str, Any]
    readiness_probe: Any
    liveness_probe: Any
    security_context: dict[str, Any]
    env: list[Any]


@dataclass(frozen=True)
class Workload:
    resource: Resource
    containers: tuple[Container, ...]
    pod_security_context: dict[str, Any]
    host_network: bool
    host_pid: bool
    host_ipc: bool


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    path: str
    line: int | None
    kind: str
    namespace: str
    name: str
    container: str | None
    message: str
    fix: str

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.name
        return data


@dataclass(frozen=True)
class ParseError:
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"path": self.path, "message": self.message}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    errors: list[ParseError] = field(default_factory=list)


def make_finding(
    resource: Resource,
    *,
    rule_id: str,
    severity: Severity,
    message: str,
    fix: str,
    container: str | None = None,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=severity,
        path=resource.path,
        line=resource.line,
        kind=resource.kind,
        namespace=resource.namespace,
        name=resource.name,
        container=container,
        message=message,
        fix=fix,
    )
