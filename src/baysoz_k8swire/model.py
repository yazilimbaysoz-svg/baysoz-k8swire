"""Core data model for baysoz-k8swire.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"error": 0, "warning": 1, "note": 2}


@dataclass(frozen=True, slots=True)
class SourceLoc:
    path: str
    doc_index: int
    kind: str
    name: str
    namespace: str | None = None

    def display_name(self) -> str:
        ns = self.namespace or "<cluster-or-default>"
        return f"{self.kind}/{ns}/{self.name}"


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    source: SourceLoc
    ref_kind: str
    ref_name: str
    ref_namespace: str | None = None
    field: str = ""
    help_text: str = ""

    def sort_key(self) -> tuple[Any, ...]:
        return (
            SEVERITY_ORDER.get(self.severity, 9),
            self.rule_id,
            self.source.path,
            self.source.doc_index,
            self.source.kind,
            self.source.name,
            self.ref_kind,
            self.ref_name,
            self.field,
            self.message,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "field": self.field,
            "ref": {
                "kind": self.ref_kind,
                "name": self.ref_name,
                "namespace": self.ref_namespace,
            },
            "source": {
                "path": self.source.path,
                "doc_index": self.source.doc_index,
                "kind": self.source.kind,
                "name": self.source.name,
                "namespace": self.source.namespace,
            },
            "help": self.help_text,
        }


@dataclass(slots=True)
class Resource:
    api_version: str
    kind: str
    name: str
    namespace: str | None
    path: str
    doc_index: int
    raw: dict[str, Any]
    labels: dict[str, str] = field(default_factory=dict)

    @property
    def loc(self) -> SourceLoc:
        return SourceLoc(
            path=self.path,
            doc_index=self.doc_index,
            kind=self.kind,
            name=self.name,
            namespace=self.namespace,
        )

    def key(self, kind: str | None = None) -> tuple[str, str, str]:
        k = kind or self.kind
        ns = self.namespace or "default"
        return (k, ns, self.name)


@dataclass(slots=True)
class Inventory:
    resources: list[Resource] = field(default_factory=list)

    def add(self, resource: Resource) -> None:
        self.resources.append(resource)

    def by_kind(self, kind: str) -> list[Resource]:
        return [r for r in self.resources if r.kind == kind]

    def names(self, kind: str, namespace: str | None) -> set[str]:
        ns = namespace or "default"
        return {r.name for r in self.resources if r.kind == kind and (r.namespace or "default") == ns}

    def has(self, kind: str, name: str, namespace: str | None) -> bool:
        ns = namespace or "default"
        return any(
            r.kind == kind and r.name == name and (r.namespace or "default") == ns
            for r in self.resources
        )
