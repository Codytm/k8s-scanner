from __future__ import annotations

from k8sscan.model import Finding, Severity, Workload, make_finding

_FIX = "Pin the image to an immutable tag or digest, for example example.com/app:1.2.3."


def check_images(workload: Workload) -> list[Finding]:
    findings: list[Finding] = []
    for container in workload.containers:
        problem = image_problem(container.image)
        if problem is None:
            continue
        findings.append(
            make_finding(
                workload.resource,
                rule_id="latest-tag",
                severity=Severity.high,
                container=container.name,
                message=_message(container.image, problem),
                fix=_FIX,
            )
        )
    return findings


def image_problem(image: str | None) -> str | None:
    """Return a problem code, or None when the image reference is pinned."""
    if image is None or not image.strip():
        return "missing"
    image = image.strip()
    name, separator, _digest = image.partition("@")
    segment = name.rsplit("/", 1)[-1]
    if ":" not in segment:
        if separator:
            return None
        return "untagged"
    tag = segment.split(":", 1)[1]
    if tag == "":
        return "empty"
    if tag.lower() == "latest":
        return "latest"
    return None


def _message(image: str | None, problem: str) -> str:
    shown = (image or "").strip()
    if problem == "missing":
        return "Container does not set an image."
    if problem == "untagged":
        return (
            f"Container image {shown} has no tag. "
            "The runtime pulls the latest tag, so deploys are not reproducible."
        )
    if problem == "empty":
        return f"Container image {shown} has an empty tag."
    return (
        f"Container image {shown} uses the latest tag, so deploys are not reproducible."
    )
