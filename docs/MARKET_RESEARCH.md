# Market Research — baysoz-k8swire

**Baysöz Labs** (<baysozlabs@proton.me>) — DevOps Platform Division

## Problem

Kubernetes platform teams repeatedly ship manifest bundles that are individually schema-valid but operationally broken because references do not resolve: a Deployment points at a missing ConfigMap/Secret, a Service selector matches no Pod labels, an Ingress backend names a Service that does not exist, an HPA targets a missing workload, or RBAC binds to absent roles/service accounts. These failures surface late (apply-time, rollout-time, or incident-time) and create noisy GitOps reconciliation loops.

The failure mode is structural: Kubernetes objects are loosely coupled by string references and label selectors. Schema validators prove shape, not wiring.

## Ecosystem Evidence

### Existing tools and the gap

| Tool | Strength | Gap for this problem |
|---|---|---|
| kubeconform / kubeval | JSON-schema validation | No cross-object reference or selector resolution |
| kube-score | Best-practice checks | Limited cross-manifest reference graph; not focused as a reference-integrity oracle |
| kube-linter | Security/best-practice linting | Rule-centric, not a deterministic manifest wiring oracle with SARIF-first CI contract |
| Polaris / Datree (commercial/legacy) | Policy checks | Heavy policy surface / SaaS or broad scope; not a small offline reference-integrity gate |
| kubectl apply --dry-run=server | Real API validation | Requires cluster access; not safe for offline CI/pre-merge gate; misses multi-file packaging issues |

### Why this is still painful in 2026-2027

1. **GitOps decomposition**: Kustomize/Helm outputs and app-of-apps layouts split related objects across files. A renamed Secret or label refactor silently breaks consumers.
2. **Platform self-service**: Platform teams accept PRs from app teams; reviewers cannot mentally resolve every selector/ref across namespaces.
3. **AI-generated manifests**: LLM/copilot-generated YAML often has plausible-but-nonexistent names (`app-config`, `api-sa`) and selector typos.
4. **Offline/airgapped CI**: Regulated environments need deterministic checks without cluster credentials.
5. **SARIF-native security programs**: Platform teams want findings in code scanning pipelines, not only human text.

## Target Users

- Platform engineers maintaining GitOps repositories.
- DevOps/SRE teams gating manifest PRs in CI.
- Kubernetes operators bundling install manifests for offline environments.
- Internal developer platform teams providing safe self-service templates.

## Product Direction

`baysoz-k8swire` is an offline cross-reference integrity oracle for Kubernetes manifests.

### v0.1 scope (shipped)

- Missing references: ConfigMap, Secret, ServiceAccount, PVC, imagePullSecret.
- Selector mismatches: Service, PodDisruptionBudget, NetworkPolicy.
- Ingress wiring: backend Service, TLS Secret, IngressClass (scan-aware).
- HPA scale target existence.
- RBAC reference warnings when role/SA inventory is present.
- Duplicate kind/namespace/name identities.
- Deterministic text/JSON/SARIF 2.1.0 outputs.
- CI-friendly `--fail-on` severity gate.

### Non-goals (v0.1)

- Live cluster queries.
- Full policy engine / Rego.
- Helm rendering (users can render then scan).
- Full label expression evaluation (`matchExpressions`) beyond safe defaults.
- CRD-specific semantic validation.

## Differentiation

- **Deterministic & offline**: no cluster, no network, no telemetry.
- **Integrity oracle, not style linter**: focuses on broken wiring that causes runtime failure.
- **Scan-aware warnings**: avoids noisy false positives when cluster-supplied objects are not in the scan.
- **SARIF 2.1.0 first-class**: plugs into GitHub code scanning / CI gates.
- **Small dependency surface**: Python 3.13+ and PyYAML only.

## Business/Adoption Rationale

A narrow, trustworthy gate is easier to adopt than a broad policy platform. Teams can add `baysoz-k8swire` as a pre-merge check next to kubeconform: schema validity + wiring integrity. The CLI/JSON/SARIF contract makes it composable in platform pipelines and suitable for future managed policy packs.

## Risks

- False positives when referenced objects are cluster-provided (mitigated by scan-aware rules).
- Incomplete coverage of all Kubernetes reference types (mitigated by explicit rule IDs and roadmap).
- YAML edge cases / custom generators (mitigated by safe_load and deterministic behavior).

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
