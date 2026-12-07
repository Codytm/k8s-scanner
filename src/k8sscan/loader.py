from __future__ import annotations

from pathlib import Path

import yaml

from k8sscan.model import ParseError, Resource

YAML_SUFFIXES = {".yaml", ".yml"}


def load_paths(paths: list[str]) -> tuple[list[Resource], list[ParseError]]:
    resources: list[Resource] = []
    errors: list[ParseError] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            errors.append(ParseError(str(path), "path does not exist"))
            continue
        for file in _iter_files(path):
            found, failed = load_file(file)
            resources.extend(found)
            errors.extend(failed)
    return resources, errors


def load_file(path: Path) -> tuple[list[Resource], list[ParseError]]:
    location = str(path.resolve())
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [], [ParseError(location, str(exc))]
    except UnicodeDecodeError as exc:
        return [], [ParseError(location, f"file is not valid UTF-8: {exc}")]

    try:
        nodes = list(yaml.compose_all(text))
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        return [], [ParseError(location, _yaml_message(exc))]

    if len(nodes) != len(docs):
        nodes = [None] * len(docs)

    resources: list[Resource] = []
    for node, doc in zip(nodes, docs):
        resource = _resource_from_doc(doc, node, location)
        if resource is not None:
            resources.append(resource)
    return resources, []


def _iter_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    files = [
        item
        for item in path.rglob("*")
        if item.is_file() and item.suffix.lower() in YAML_SUFFIXES
    ]
    return sorted(files)


def _resource_from_doc(doc: object, node: object, path: str) -> Resource | None:
    if not isinstance(doc, dict):
        return None
    if "apiVersion" not in doc or "kind" not in doc:
        return None
    metadata = doc.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    name = metadata.get("name")
    namespace = metadata.get("namespace") or "default"
    return Resource(
        api_version=str(doc.get("apiVersion")),
        kind=str(doc["kind"]),
        name="" if name is None else str(name),
        namespace=str(namespace),
        raw=doc,
        path=path,
        line=_line_number(node),
    )


def _line_number(node: object) -> int | None:
    mark = getattr(node, "start_mark", None)
    if mark is None:
        return None
    line = getattr(mark, "line", None)
    if not isinstance(line, int):
        return None
    return line + 1


def _yaml_message(exc: yaml.YAMLError) -> str:
    message = str(exc).strip()
    return message or "invalid YAML"
