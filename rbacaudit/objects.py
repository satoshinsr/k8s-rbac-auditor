"""Read Kubernetes objects from files or from kubectl, and find the pod inside each one."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

SUFFIXES = {".yaml", ".yml", ".json"}


class InputError(ValueError):
    """An input is missing, malformed or not what the option expects."""


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise InputError(f"cannot read {path.name}") from None


def parse(path: Path) -> list:
    """Return every document in a file. Errors give the position, never the text found there."""
    text = read_text(path)
    try:
        return [json.loads(text)] if path.suffix == ".json" else list(yaml.safe_load_all(text))
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark or exc.context_mark
        raise InputError(f"{path.name} is not valid YAML" + (f", line {mark.line + 1}" if mark else "")) from None
    except (yaml.YAMLError, ValueError):
        raise InputError(f"{path.name} is not valid {'JSON' if path.suffix == '.json' else 'YAML'}") from None


def expand(document) -> list[dict]:
    if isinstance(document, dict) and str(document.get("kind", "")).endswith("List") and isinstance(document.get("items"), list):
        return [item for entry in document["items"] for item in expand(entry)]
    if isinstance(document, dict) and document.get("kind") and document.get("apiVersion"):
        return [document]
    return []


def load(paths: list[Path]) -> list[dict]:
    """Load every Kubernetes object under the given files and folders, in a fixed order."""
    files = []
    for path in paths:
        if path.is_dir():
            files += sorted(p for p in path.rglob("*") if p.is_file() and p.suffix in SUFFIXES)
        elif path.is_file():
            files.append(path)
        else:
            raise InputError(f"{path.name} does not exist")
    objects = [obj for file in files for document in parse(file) for obj in expand(document)]
    objects = [obj for obj in objects if obj["kind"] != "Kustomization"]
    if not objects:
        raise InputError("no Kubernetes objects were found")
    return objects


def label(obj: dict) -> str:
    meta = obj.get("metadata") or {}
    name = meta.get("name") or meta.get("generateName") or "unnamed"
    namespace = meta.get("namespace")
    return f"{namespace}/{obj['kind']}/{name}" if namespace else f"{obj['kind']}/{name}"


def pod_spec(obj: dict) -> dict | None:
    spec = obj.get("spec") or {}
    if obj["kind"] == "Pod":
        return spec
    if obj["kind"] == "CronJob":
        spec = (spec.get("jobTemplate") or {}).get("spec") or {}
    template = spec.get("template")
    return (template.get("spec") or {}) if isinstance(template, dict) else None


def containers(spec: dict) -> list[dict]:
    return [c for key in ("initContainers", "containers", "ephemeralContainers") for c in spec.get(key) or []]


def owned(obj: dict) -> bool:
    """True for something a controller made. Its template is read from the controller instead."""
    return any(ref.get("controller") for ref in (obj.get("metadata") or {}).get("ownerReferences") or [])
