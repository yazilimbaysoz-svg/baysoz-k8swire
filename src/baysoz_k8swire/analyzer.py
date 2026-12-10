"""Static cross-reference analyzer for Kubernetes manifests.

Built by Baysöz Labs <baysozlabs@proton.me>.
"""

from __future__ import annotations

from typing import Any, Iterator

from .model import Finding, Inventory, Resource

WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
POD_SPEC_KINDS = WORKLOAD_KINDS | {"Pod", "CronJob"}


def _iter_pod_specs(resource: Resource) -> Iterator[tuple[dict[str, Any], str]]:
    raw = resource.raw
    kind = resource.kind
    if kind == "Pod":
        spec = raw.get("spec")
        if isinstance(spec, dict):
            yield spec, "spec"
        return
    if kind == "CronJob":
        spec = (
            raw.get("spec", {})
            .get("jobTemplate", {})
            .get("spec", {})
            .get("template", {})
            .get("spec")
        )
        if isinstance(spec, dict):
            yield spec, "spec.jobTemplate.spec.template.spec"
        return
    if kind in WORKLOAD_KINDS | {"ReplicationController"}:
        spec = raw.get("spec", {}).get("template", {}).get("spec")
        if isinstance(spec, dict):
            yield spec, "spec.template.spec"
        return


def _iter_containers(pod_spec: dict[str, Any]) -> Iterator[tuple[dict[str, Any], str]]:
    for key in ("containers", "initContainers", "ephemeralContainers"):
        items = pod_spec.get(key)
        if not isinstance(items, list):
            continue
        for i, c in enumerate(items):
            if isinstance(c, dict):
                yield c, f"{key}[{i}]"


def _as_dict(value: Any) -> dict[str, Any] | None:
    return value if isinstance(value, dict) else None


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _as_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _selector_matches(selector: dict[str, str], labels: dict[str, str]) -> bool:
    if not selector:
        return False
    for k, v in selector.items():
        if labels.get(k) != v:
            return False
    return True


def _pod_template_labels(resource: Resource) -> dict[str, str] | None:
    raw = resource.raw
    kind = resource.kind
    if kind == "Pod":
        meta = raw.get("metadata")
        if isinstance(meta, dict) and isinstance(meta.get("labels"), dict):
            return {k: v for k, v in meta["labels"].items() if isinstance(k, str) and isinstance(v, str)}
        return {}
    if kind == "CronJob":
        meta = raw.get("spec", {}).get("jobTemplate", {}).get("spec", {}).get("template", {}).get("metadata")
    else:
        meta = raw.get("spec", {}).get("template", {}).get("metadata")
    if isinstance(meta, dict) and isinstance(meta.get("labels"), dict):
        return {k: v for k, v in meta["labels"].items() if isinstance(k, str) and isinstance(v, str)}
    if isinstance(meta, dict):
        return {}
    # no template metadata; fallback none means unknown
    if kind in WORKLOAD_KINDS:
        return {}
    return None


def _workload_templates(inventory: Inventory) -> list[Resource]:
    kinds = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Pod", "Job", "CronJob"}
    return [r for r in inventory.resources if r.kind in kinds]


def analyze(inventory: Inventory) -> list[Finding]:
    findings: list[Finding] = []
    _check_duplicates(inventory, findings)
    for resource in inventory.resources:
        _check_pod_spec_refs(resource, inventory, findings)
        _check_service(resource, inventory, findings)
        _check_ingress(resource, inventory, findings)
        _check_hpa(resource, inventory, findings)
        _check_pdb(resource, inventory, findings)
        _check_network_policy(resource, inventory, findings)
        _check_rbac(resource, inventory, findings)
    findings.sort(key=lambda f: f.sort_key())
    return findings


def _check_duplicates(inventory: Inventory, findings: list[Finding]) -> None:
    seen: dict[tuple[str, str, str], Resource] = {}
    for r in inventory.resources:
        key = (r.kind, r.namespace or "default", r.name)
        if key in seen:
            first = seen[key]
            findings.append(
                Finding(
                    rule_id="KW000",
                    severity="error",
                    message=(
                        f"Duplicate resource identity {r.kind}/{key[1]}/{r.name} also defined in "
                        f"{first.path} (doc {first.doc_index})"
                    ),
                    source=r.loc,
                    ref_kind=r.kind,
                    ref_name=r.name,
                    ref_namespace=r.namespace,
                    field="metadata.name",
                    help_text="Resource kind+namespace+name must be unique within the scanned manifest set.",
                )
            )
        else:
            seen[key] = r


def _check_pod_spec_refs(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    for pod_spec, base in _iter_pod_specs(resource):
        _check_service_account(resource, pod_spec, base, inventory, findings)
        _check_image_pull_secrets(resource, pod_spec, base, inventory, findings)
        _check_volumes(resource, pod_spec, base, inventory, findings)
        for container, cbase in _iter_containers(pod_spec):
            prefix = f"{base}.{cbase}"
            _check_env(resource, container, prefix, inventory, findings)
            _check_env_from(resource, container, prefix, inventory, findings)


def _check_service_account(
    resource: Resource, pod_spec: dict[str, Any], base: str, inventory: Inventory, findings: list[Finding]
) -> None:
    sa = _as_str(pod_spec.get("serviceAccountName")) or _as_str(pod_spec.get("serviceAccount"))
    if not sa or sa == "default":
        return
    ns = resource.namespace
    if not inventory.has("ServiceAccount", sa, ns):
        findings.append(
            Finding(
                rule_id="KW003",
                severity="error",
                message=f"ServiceAccount '{sa}' referenced by workload does not exist in scanned manifests",
                source=resource.loc,
                ref_kind="ServiceAccount",
                ref_name=sa,
                ref_namespace=ns,
                field=f"{base}.serviceAccountName",
                help_text="Create the ServiceAccount manifest or fix the reference name/namespace.",
            )
        )


def _check_image_pull_secrets(
    resource: Resource, pod_spec: dict[str, Any], base: str, inventory: Inventory, findings: list[Finding]
) -> None:
    secrets = _as_list(pod_spec.get("imagePullSecrets"))
    for i, item in enumerate(secrets):
        entry = _as_dict(item)
        if not entry:
            continue
        name = _as_str(entry.get("name"))
        if not name:
            continue
        if not inventory.has("Secret", name, resource.namespace):
            findings.append(
                Finding(
                    rule_id="KW012",
                    severity="error",
                    message=f"imagePullSecret '{name}' does not exist in scanned manifests",
                    source=resource.loc,
                    ref_kind="Secret",
                    ref_name=name,
                    ref_namespace=resource.namespace,
                    field=f"{base}.imagePullSecrets[{i}].name",
                    help_text="Ensure the pull secret exists in the same namespace as the workload.",
                )
            )


def _check_volumes(
    resource: Resource, pod_spec: dict[str, Any], base: str, inventory: Inventory, findings: list[Finding]
) -> None:
    volumes = _as_list(pod_spec.get("volumes"))
    for i, vol in enumerate(volumes):
        v = _as_dict(vol)
        if not v:
            continue
        vbase = f"{base}.volumes[{i}]"
        cm = _as_dict(v.get("configMap"))
        if cm:
            name = _as_str(cm.get("name"))
            optional = cm.get("optional") is True
            if name and not optional and not inventory.has("ConfigMap", name, resource.namespace):
                findings.append(
                    Finding(
                        rule_id="KW001",
                        severity="error",
                        message=f"ConfigMap '{name}' referenced by volume does not exist in scanned manifests",
                        source=resource.loc,
                        ref_kind="ConfigMap",
                        ref_name=name,
                        ref_namespace=resource.namespace,
                        field=f"{vbase}.configMap.name",
                        help_text="Create the ConfigMap or mark the reference optional: true if intended.",
                    )
                )
        sec = _as_dict(v.get("secret"))
        if sec:
            name = _as_str(sec.get("secretName"))
            optional = sec.get("optional") is True
            if name and not optional and not inventory.has("Secret", name, resource.namespace):
                findings.append(
                    Finding(
                        rule_id="KW002",
                        severity="error",
                        message=f"Secret '{name}' referenced by volume does not exist in scanned manifests",
                        source=resource.loc,
                        ref_kind="Secret",
                        ref_name=name,
                        ref_namespace=resource.namespace,
                        field=f"{vbase}.secret.secretName",
                        help_text="Create the Secret or mark the reference optional: true if intended.",
                    )
                )
        pvc = _as_dict(v.get("persistentVolumeClaim"))
        if pvc:
            name = _as_str(pvc.get("claimName"))
            if name and not inventory.has("PersistentVolumeClaim", name, resource.namespace):
                findings.append(
                    Finding(
                        rule_id="KW004",
                        severity="error",
                        message=(
                            f"PersistentVolumeClaim '{name}' referenced by volume does not exist "
                            "in scanned manifests"
                        ),
                        source=resource.loc,
                        ref_kind="PersistentVolumeClaim",
                        ref_name=name,
                        ref_namespace=resource.namespace,
                        field=f"{vbase}.persistentVolumeClaim.claimName",
                        help_text="Create the PVC manifest or fix the claimName.",
                    )
                )
        proj = _as_dict(v.get("projected"))
        if proj:
            for j, src in enumerate(_as_list(proj.get("sources"))):
                s = _as_dict(src)
                if not s:
                    continue
                cm2 = _as_dict(s.get("configMap"))
                if cm2:
                    name = _as_str(cm2.get("name"))
                    optional = cm2.get("optional") is True
                    if name and not optional and not inventory.has("ConfigMap", name, resource.namespace):
                        findings.append(_missing_ref(
                            "KW001", resource, "ConfigMap", name,
                            f"{vbase}.projected.sources[{j}].configMap.name",
                            "Create the ConfigMap or mark the reference optional: true if intended.",
                        ))
                sec2 = _as_dict(s.get("secret"))
                if sec2:
                    name = _as_str(sec2.get("name"))
                    optional = sec2.get("optional") is True
                    if name and not optional and not inventory.has("Secret", name, resource.namespace):
                        findings.append(_missing_ref(
                            "KW002", resource, "Secret", name,
                            f"{vbase}.projected.sources[{j}].secret.name",
                            "Create the Secret or mark the reference optional: true if intended.",
                        ))


def _missing_ref(rule_id: str, resource: Resource, kind: str, name: str, field: str, help_text: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity="error",
        message=f"{kind} '{name}' referenced by workload does not exist in scanned manifests",
        source=resource.loc,
        ref_kind=kind,
        ref_name=name,
        ref_namespace=resource.namespace,
        field=field,
        help_text=help_text,
    )


def _check_env(
    resource: Resource, container: dict[str, Any], prefix: str, inventory: Inventory, findings: list[Finding]
) -> None:
    env = _as_list(container.get("env"))
    for i, item in enumerate(env):
        entry = _as_dict(item)
        if not entry:
            continue
        vfr = _as_dict(entry.get("valueFrom"))
        if not vfr:
            continue
        cm = _as_dict(vfr.get("configMapKeyRef"))
        if cm:
            name = _as_str(cm.get("name"))
            optional = cm.get("optional") is True
            if name and not optional and not inventory.has("ConfigMap", name, resource.namespace):
                findings.append(_missing_ref(
                    "KW001", resource, "ConfigMap", name,
                    f"{prefix}.env[{i}].valueFrom.configMapKeyRef.name",
                    "Create the ConfigMap or mark the reference optional: true if intended.",
                ))
        sec = _as_dict(vfr.get("secretKeyRef"))
        if sec:
            name = _as_str(sec.get("name"))
            optional = sec.get("optional") is True
            if name and not optional and not inventory.has("Secret", name, resource.namespace):
                findings.append(_missing_ref(
                    "KW002", resource, "Secret", name,
                    f"{prefix}.env[{i}].valueFrom.secretKeyRef.name",
                    "Create the Secret or mark the reference optional: true if intended.",
                ))


def _check_env_from(
    resource: Resource, container: dict[str, Any], prefix: str, inventory: Inventory, findings: list[Finding]
) -> None:
    env_from = _as_list(container.get("envFrom"))
    for i, item in enumerate(env_from):
        entry = _as_dict(item)
        if not entry:
            continue
        cm = _as_dict(entry.get("configMapRef"))
        if cm:
            name = _as_str(cm.get("name"))
            optional = cm.get("optional") is True
            if name and not optional and not inventory.has("ConfigMap", name, resource.namespace):
                findings.append(_missing_ref(
                    "KW001", resource, "ConfigMap", name,
                    f"{prefix}.envFrom[{i}].configMapRef.name",
                    "Create the ConfigMap or mark the reference optional: true if intended.",
                ))
        sec = _as_dict(entry.get("secretRef"))
        if sec:
            name = _as_str(sec.get("name"))
            optional = sec.get("optional") is True
            if name and not optional and not inventory.has("Secret", name, resource.namespace):
                findings.append(_missing_ref(
                    "KW002", resource, "Secret", name,
                    f"{prefix}.envFrom[{i}].secretRef.name",
                    "Create the Secret or mark the reference optional: true if intended.",
                ))


def _check_service(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind != "Service":
        return
    spec = _as_dict(resource.raw.get("spec"))
    if not spec:
        return
    selector = spec.get("selector")
    if not isinstance(selector, dict) or not selector:
        return  # ExternalName/headless/manual endpoints services may have no selector
    sel = {k: v for k, v in selector.items() if isinstance(k, str) and isinstance(v, str)}
    if not sel:
        return
    ns = resource.namespace
    candidates = [r for r in _workload_templates(inventory) if (r.namespace or "default") == (ns or "default")]
    matched = False
    for cand in candidates:
        labels = _pod_template_labels(cand)
        if labels is not None and _selector_matches(sel, labels):
            matched = True
            break
    if not matched:
        findings.append(
            Finding(
                rule_id="KW005",
                severity="error",
                message=(
                    f"Service selector {sel!r} does not match any Pod template labels in namespace "
                    f"'{ns or 'default'}'"
                ),
                source=resource.loc,
                ref_kind="PodTemplate",
                ref_name=str(sel),
                ref_namespace=ns,
                field="spec.selector",
                help_text=(
                    "Ensure selector labels match spec.template.metadata.labels on a workload in the same namespace."
                ),
            )
        )


def _check_ingress(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind != "Ingress":
        return
    spec = _as_dict(resource.raw.get("spec"))
    if not spec:
        return
    ns = resource.namespace
    # default backend
    default_backend = _as_dict(spec.get("defaultBackend"))
    if default_backend:
        _check_ingress_backend(resource, default_backend, "spec.defaultBackend", ns, inventory, findings)
    # rules
    for ri, rule in enumerate(_as_list(spec.get("rules"))):
        r = _as_dict(rule)
        if not r:
            continue
        http = _as_dict(r.get("http"))
        if not http:
            continue
        for pi, path in enumerate(_as_list(http.get("paths"))):
            p = _as_dict(path)
            if not p:
                continue
            backend = _as_dict(p.get("backend"))
            if backend:
                _check_ingress_backend(
                    resource, backend, f"spec.rules[{ri}].http.paths[{pi}].backend", ns, inventory, findings
                )
    # ingressClassName
    icn = _as_str(spec.get("ingressClassName"))
    if icn and inventory.by_kind("IngressClass") and not inventory.has("IngressClass", icn, None):
        # only warn when IngressClass objects are present in the scanned set (cluster-aware scan)
        findings.append(
            Finding(
                rule_id="KW009",
                severity="warning",
                message=f"IngressClass '{icn}' not found in scanned manifests",
                source=resource.loc,
                ref_kind="IngressClass",
                ref_name=icn,
                ref_namespace=None,
                field="spec.ingressClassName",
                help_text="Provide the IngressClass manifest or confirm the cluster supplies it.",
            )
        )
    # tls secret
    for ti, tls in enumerate(_as_list(spec.get("tls"))):
        t = _as_dict(tls)
        if not t:
            continue
        secret_name = _as_str(t.get("secretName"))
        if secret_name and not inventory.has("Secret", secret_name, ns):
            findings.append(_missing_ref(
                "KW002", resource, "Secret", secret_name,
                f"spec.tls[{ti}].secretName",
                "Create the TLS Secret in the same namespace as the Ingress.",
            ))


def _check_ingress_backend(
    resource: Resource,
    backend: dict[str, Any],
    field: str,
    ns: str | None,
    inventory: Inventory,
    findings: list[Finding],
) -> None:
    svc = _as_dict(backend.get("service"))
    if not svc:
        return
    name = _as_str(svc.get("name"))
    if not name:
        return
    if not inventory.has("Service", name, ns):
        findings.append(
            Finding(
                rule_id="KW006",
                severity="error",
                message=f"Service '{name}' referenced by Ingress backend does not exist in scanned manifests",
                source=resource.loc,
                ref_kind="Service",
                ref_name=name,
                ref_namespace=ns,
                field=f"{field}.service.name",
                help_text="Create the Service manifest or fix the backend service name.",
            )
        )


def _check_hpa(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind != "HorizontalPodAutoscaler":
        return
    spec = _as_dict(resource.raw.get("spec"))
    if not spec:
        return
    scale_target = _as_dict(spec.get("scaleTargetRef"))
    if not scale_target:
        return
    kind = _as_str(scale_target.get("kind"))
    name = _as_str(scale_target.get("name"))
    if not kind or not name:
        return
    scalable = {"Deployment", "StatefulSet", "ReplicaSet", "ReplicationController"}
    if kind not in scalable:
        return
    if not inventory.has(kind, name, resource.namespace):
        findings.append(
            Finding(
                rule_id="KW007",
                severity="error",
                message=f"HPA scaleTargetRef {kind}/{name} does not exist in scanned manifests",
                source=resource.loc,
                ref_kind=kind,
                ref_name=name,
                ref_namespace=resource.namespace,
                field="spec.scaleTargetRef",
                help_text="Ensure the target workload exists in the same namespace as the HPA.",
            )
        )


def _check_pdb(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind != "PodDisruptionBudget":
        return
    spec = _as_dict(resource.raw.get("spec"))
    if not spec:
        return
    selector = _as_dict(spec.get("selector"))
    if not selector:
        return
    match_labels = selector.get("matchLabels")
    if not isinstance(match_labels, dict) or not match_labels:
        # matchExpressions-only selectors not evaluated in v0.1
        return
    sel = {k: v for k, v in match_labels.items() if isinstance(k, str) and isinstance(v, str)}
    if not sel:
        return
    ns = resource.namespace
    candidates = [r for r in _workload_templates(inventory) if (r.namespace or "default") == (ns or "default")]
    matched = False
    for cand in candidates:
        labels = _pod_template_labels(cand)
        if labels is not None and _selector_matches(sel, labels):
            matched = True
            break
    if not matched:
        findings.append(
            Finding(
                rule_id="KW008",
                severity="warning",
                message=f"PDB selector {sel!r} does not match any Pod template labels in namespace '{ns or 'default'}'",
                source=resource.loc,
                ref_kind="PodTemplate",
                ref_name=str(sel),
                ref_namespace=ns,
                field="spec.selector.matchLabels",
                help_text="Ensure PDB selector matches pod template labels of targeted workloads.",
            )
        )


def _check_network_policy(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind != "NetworkPolicy":
        return
    spec = _as_dict(resource.raw.get("spec"))
    if not spec:
        return
    pod_selector = _as_dict(spec.get("podSelector"))
    if pod_selector is None:
        return
    match_labels = pod_selector.get("matchLabels")
    # empty podSelector selects all pods in namespace; that's valid
    if match_labels is None:
        # if podSelector is {} (select all) or uses only matchExpressions, skip
        if pod_selector == {}:
            return
        if "matchExpressions" in pod_selector and not match_labels:
            return
        return
    if not isinstance(match_labels, dict) or not match_labels:
        return
    sel = {k: v for k, v in match_labels.items() if isinstance(k, str) and isinstance(v, str)}
    if not sel:
        return
    ns = resource.namespace
    candidates = [r for r in _workload_templates(inventory) if (r.namespace or "default") == (ns or "default")]
    matched = False
    for cand in candidates:
        labels = _pod_template_labels(cand)
        if labels is not None and _selector_matches(sel, labels):
            matched = True
            break
    if not matched:
        findings.append(
            Finding(
                rule_id="KW010",
                severity="warning",
                message=(
                    f"NetworkPolicy podSelector {sel!r} does not match any Pod template labels in namespace "
                    f"'{ns or 'default'}'"
                ),
                source=resource.loc,
                ref_kind="PodTemplate",
                ref_name=str(sel),
                ref_namespace=ns,
                field="spec.podSelector.matchLabels",
                help_text=(
                    "Ensure NetworkPolicy selector targets intended pods; empty selector matches all pods in namespace."
                ),
            )
        )


def _check_rbac(resource: Resource, inventory: Inventory, findings: list[Finding]) -> None:
    if resource.kind not in ("RoleBinding", "ClusterRoleBinding"):
        return
    raw = resource.raw
    role_ref = _as_dict(raw.get("roleRef"))
    if role_ref:
        kind = _as_str(role_ref.get("kind"))
        name = _as_str(role_ref.get("name"))
        if kind in ("Role", "ClusterRole") and name:
            if kind == "Role":
                exists = inventory.has("Role", name, resource.namespace)
            else:
                exists = inventory.has("ClusterRole", name, None)
            # Only flag missing Role/ClusterRole when at least one of that kind is present in scan
            # (avoid noisy cluster-default misses)
            known = inventory.by_kind(kind)
            if known and not exists:
                findings.append(
                    Finding(
                        rule_id="KW011",
                        severity="warning",
                        message=f"{resource.kind} references {kind} '{name}' which is not present in scanned manifests",
                        source=resource.loc,
                        ref_kind=kind,
                        ref_name=name,
                        ref_namespace=resource.namespace if kind == "Role" else None,
                        field="roleRef.name",
                        help_text=(
                            "Provide the referenced role manifest or confirm it is supplied by the cluster/platform."
                        ),
                    )
                )

    for si, sub in enumerate(_as_list(raw.get("subjects"))):
        s = _as_dict(sub)
        if not s:
            continue
        kind = _as_str(s.get("kind"))
        name = _as_str(s.get("name"))
        ns = _as_str(s.get("namespace")) or resource.namespace
        if kind == "ServiceAccount" and name:
            # skip default and system: service accounts
            if name == "default" or name.startswith("system:"):
                continue
            known_sas = inventory.by_kind("ServiceAccount")
            if known_sas and not inventory.has("ServiceAccount", name, ns):
                findings.append(
                    Finding(
                        rule_id="KW003",
                        severity="warning",
                        message=f"{resource.kind} subject ServiceAccount '{name}' not found in scanned manifests",
                        source=resource.loc,
                        ref_kind="ServiceAccount",
                        ref_name=name,
                        ref_namespace=ns,
                        field=f"subjects[{si}].name",
                        help_text="Create the ServiceAccount or confirm it exists in the target cluster.",
                    )
                )
