"""Manifest loader for baysoz-k8swire.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .model import Inventory, Resource

SUPPORTED_EXTENSIONS = {".yaml", ".yml"}


def _is_k8s_object(doc: Any) -> bool:
    return isinstance(doc, dict) and isinstance(doc.get("kind"), str) and isinstance(
        doc.get("metadata"), dict
    )


def _normalize_name(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    name = value.strip()
    return name or None


def load_resource(doc: dict[str, Any], path: str, doc_index: int) -> Resource | None:
    kind = doc.get("kind")
    metadata = doc.get("metadata")
    if not isinstance(kind, str) or not isinstance(metadata, dict):
        return None
    name = _normalize_name(metadata.get("name"))
    if name is None:
        return None
    api_version = str(doc.get("apiVersion") or "v1")
    namespace = _normalize_name(metadata.get("namespace"))
    labels_raw = metadata.get("labels")
    labels: dict[str, str] = {}
    if isinstance(labels_raw, dict):
        for k, v in labels_raw.items():
            if isinstance(k, str) and isinstance(v, str):
                labels[k] = v
    return Resource(
        api_version=api_version,
        kind=kind,
        name=name,
        namespace=namespace,
        path=path,
        doc_index=doc_index,
        raw=doc,
        labels=labels,
    )


def load_path(path: Path) -> Inventory:
    inventory = Inventory()
    files = _collect_files(path)
    for file_path in files:
        inventory.resources.extend(load_file(file_path))
    return inventory


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if path.is_dir():
        out = [p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in SUPPORTED_EXTENSIONS]
        return sorted(out)
    raise FileNotFoundError(f"Path not found: {path}")


def load_file(path: Path) -> list[Resource]:
    text = path.read_text(encoding="utf-8")
    docs = list(yaml.safe_load_all(text))
    resources: list[Resource] = []
    for idx, doc in enumerate(docs):
        if doc is None:
            continue
        if not _is_k8s_object(doc):
            continue
        resource = load_resource(doc, str(path), idx)
        if resource is not None:
            resources.append(resource)
    return resources
