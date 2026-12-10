"""Report renderers for baysoz-k8swire.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .model import Finding, Inventory

RULE_DEFS: dict[str, dict[str, str]] = {
    "KW000": {"name": "duplicate-resource-identity", "short": "Duplicate kind/namespace/name identity"},
    "KW001": {"name": "missing-configmap-reference", "short": "Referenced ConfigMap not found"},
    "KW002": {"name": "missing-secret-reference", "short": "Referenced Secret not found"},
    "KW003": {"name": "missing-serviceaccount-reference", "short": "Referenced ServiceAccount not found"},
    "KW004": {"name": "missing-pvc-reference", "short": "Referenced PersistentVolumeClaim not found"},
    "KW005": {"name": "service-selector-mismatch", "short": "Service selector matches no pod template"},
    "KW006": {"name": "missing-ingress-backend-service", "short": "Ingress backend Service not found"},
    "KW007": {"name": "missing-hpa-scale-target", "short": "HPA scaleTargetRef not found"},
    "KW008": {"name": "pdb-selector-mismatch", "short": "PDB selector matches no pod template"},
    "KW009": {"name": "missing-ingress-class", "short": "IngressClass not found in scanned manifests"},
    "KW010": {"name": "networkpolicy-selector-mismatch", "short": "NetworkPolicy selector matches no pod template"},
    "KW011": {"name": "missing-rbac-role-reference", "short": "Referenced Role/ClusterRole not found"},
    "KW012": {"name": "missing-image-pull-secret", "short": "Referenced imagePullSecret not found"},
}


def summarize(findings: list[Finding], inventory: Inventory) -> dict[str, Any]:
    by_sev: dict[str, int] = {"error": 0, "warning": 0, "note": 0}
    by_rule: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
    kinds: dict[str, int] = {}
    for r in inventory.resources:
        kinds[r.kind] = kinds.get(r.kind, 0) + 1
    return {
        "tool": "baysoz-k8swire",
        "version": __version__,
        "vendor": "Baysöz Labs <baysozlabs@proton.me>",
        "resources_scanned": len(inventory.resources),
        "kinds": dict(sorted(kinds.items())),
        "findings_total": len(findings),
        "by_severity": by_sev,
        "by_rule": dict(sorted(by_rule.items())),
    }


def render_text(findings: list[Finding], inventory: Inventory) -> str:
    summary = summarize(findings, inventory)
    lines: list[str] = []
    lines.append(f"baysoz-k8swire {__version__} — Baysöz Labs <baysozlabs@proton.me>")
    lines.append(
        f"Scanned {summary['resources_scanned']} resources | "
        f"findings: {summary['findings_total']} "
        f"(error={summary['by_severity']['error']}, "
        f"warning={summary['by_severity']['warning']}, "
        f"note={summary['by_severity']['note']})"
    )
    if not findings:
        lines.append("PASS: no cross-reference integrity issues detected.")
        return "\n".join(lines) + "\n"
    lines.append("")
    for f in findings:
        loc = f.source
        ns = loc.namespace or "default"
        ref_ns = f.ref_namespace or "default"
        lines.append(
            f"[{f.severity.upper()}] {f.rule_id} {loc.path} (doc {loc.doc_index}) "
            f"{loc.kind}/{ns}/{loc.name} -> {f.ref_kind}/{ref_ns}/{f.ref_name}"
        )
        lines.append(f"  field: {f.field}")
        lines.append(f"  {f.message}")
        if f.help_text:
            lines.append(f"  help: {f.help_text}")
    lines.append("")
    lines.append("FAIL: cross-reference integrity issues detected.")
    return "\n".join(lines) + "\n"


def render_json(findings: list[Finding], inventory: Inventory) -> str:
    payload = {
        "summary": summarize(findings, inventory),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=False) + "\n"


def _sarif_level(severity: str) -> str:
    if severity == "error":
        return "error"
    if severity == "warning":
        return "warning"
    return "note"


def render_sarif(findings: list[Finding], inventory: Inventory) -> str:
    rules = []
    seen: set[str] = set()
    for f in findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        meta = RULE_DEFS.get(f.rule_id, {"name": f.rule_id.lower(), "short": f.rule_id})
        rules.append(
            {
                "id": f.rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["short"]},
                "fullDescription": {"text": meta["short"]},
                "defaultConfiguration": {"level": _sarif_level(f.severity)},
                "help": {"text": f.help_text or meta["short"]},
                "properties": {"precision": "high", "tags": ["kubernetes", "gitops", "integrity"]},
            }
        )
    results = []
    for f in findings:
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.source.path},
                        },
                        "logicalLocations": [
                            {
                                "name": f.source.display_name(),
                                "kind": "object",
                                "fullyQualifiedName": f.field,
                            }
                        ],
                    }
                ],
                "properties": {
                    "resourceKind": f.source.kind,
                    "resourceName": f.source.name,
                    "resourceNamespace": f.source.namespace,
                    "refKind": f.ref_kind,
                    "refName": f.ref_name,
                    "refNamespace": f.ref_namespace,
                    "field": f.field,
                },
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-k8swire",
                        "version": __version__,
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-k8swire",
                        "organization": "Baysöz Labs",
                        "semanticVersion": __version__,
                        "rules": rules,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "properties": {
                            "vendor": "Baysöz Labs <baysozlabs@proton.me>",
                            "resourcesScanned": len(inventory.resources),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"
