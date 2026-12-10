# baysoz-k8swire

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-k8swire/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-k8swire/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Baysöz Labs](https://img.shields.io/badge/Bays%C3%B6z%20Labs-baysozlabs%40proton.me-6f42c1.svg)](mailto:baysozlabs@proton.me)

**baysoz-k8swire** is an offline Kubernetes manifest cross-reference integrity oracle by **Baysöz Labs** (<baysozlabs@proton.me>).

It catches broken wiring before apply/reconcile: missing ConfigMaps/Secrets/ServiceAccounts/PVCs, Service/PDB/NetworkPolicy selector mismatches, missing Ingress backends/TLS secrets, missing HPA targets, RBAC reference gaps, and duplicate resource identities. It emits deterministic text, JSON, and SARIF 2.1.0 for CI gates.

## Why

Schema-valid YAML can still be deploy-broken. Kubernetes objects are connected by string names and label selectors; a typo or rename becomes a runtime failure (`CreateContainerConfigError`, pending rollout, dead Service endpoints, inert policies). Platform teams need a fast offline gate that proves references resolve inside the manifest bundle.

## Features

- Offline static analysis (no cluster, no network).
- Deterministic findings and stable ordering.
- Rules KW000-KW012 covering common GitOps wiring failures.
- Scan-aware RBAC/IngressClass warnings to reduce false positives.
- Output formats: `text`, `json`, `sarif` (SARIF 2.1.0).
- CI gate mode: `--fail-on error|warning|never`.
- Python 3.13+, minimal dependency (`PyYAML`).

## Install

```bash
git clone https://github.com/yazilimbaysoz-svg/baysoz-k8swire.git
cd baysoz-k8swire
uv venv
uv pip install -e .
```

## Usage

```bash
baysoz-k8swire --version
baysoz-k8swire scan ./manifests
baysoz-k8swire scan ./manifests --format json
baysoz-k8swire scan ./manifests --format sarif --output results.sarif
baysoz-k8swire scan ./manifests --fail-on warning
```

## Real CLI Output

Command:

```bash
uv run baysoz-k8swire scan /tmp/baysoz-k8swire-demo --format text
```

Output:

```text
baysoz-k8swire 0.1.0 — Baysöz Labs <baysozlabs@proton.me>
Scanned 3 resources | findings: 4 (error=4, warning=0, note=0)

[ERROR] KW001 /tmp/baysoz-k8swire-demo/bad.yaml (doc 0) Deployment/prod/api -> ConfigMap/prod/app-config
  field: spec.template.spec.volumes[0].configMap.name
  ConfigMap 'app-config' referenced by volume does not exist in scanned manifests
  help: Create the ConfigMap or mark the reference optional: true if intended.
[ERROR] KW002 /tmp/baysoz-k8swire-demo/bad.yaml (doc 0) Deployment/prod/api -> Secret/prod/db-secret
  field: spec.template.spec.containers[0].env[0].valueFrom.secretKeyRef.name
  Secret 'db-secret' referenced by workload does not exist in scanned manifests
  help: Create the Secret or mark the reference optional: true if intended.
[ERROR] KW003 /tmp/baysoz-k8swire-demo/bad.yaml (doc 0) Deployment/prod/api -> ServiceAccount/prod/api-sa
  field: spec.template.spec.serviceAccountName
  ServiceAccount 'api-sa' referenced by workload does not exist in scanned manifests
  help: Create the ServiceAccount manifest or fix the reference name/namespace.
[ERROR] KW005 /tmp/baysoz-k8swire-demo/bad.yaml (doc 1) Service/prod/api -> PodTemplate/prod/{'app': 'api'}
  field: spec.selector
  Service selector {'app': 'api'} does not match any Pod template labels in namespace 'prod'
  help: Ensure selector labels match spec.template.metadata.labels on a workload in the same namespace.

FAIL: cross-reference integrity issues detected.
```

## Architecture

```mermaid
flowchart LR
    A[YAML manifests] --> B[loader.py\nsafe_load_all + normalize]
    B --> C[model.Inventory]
    C --> D[analyzer.py\nKW000..KW012 rules]
    D --> E[report.py]
    E --> F[text]
    E --> G[json]
    E --> H[sarif 2.1.0]
    D --> I[cli.py exit gate]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Rule Catalog

| Rule | Severity | Detects |
|---|---|---|
| KW000 | error | Duplicate kind/namespace/name identity |
| KW001 | error | Missing ConfigMap reference |
| KW002 | error | Missing Secret reference |
| KW003 | error/warn | Missing ServiceAccount reference (workload ref = error; RBAC subject = warning when SAs scanned) |
| KW004 | error | Missing PVC reference |
| KW005 | error | Service selector matches no pod template |
| KW006 | error | Ingress backend Service missing |
| KW007 | error | HPA scaleTargetRef missing |
| KW008 | warning | PDB selector matches no pod template |
| KW009 | warning | IngressClass missing (only when IngressClasses scanned) |
| KW010 | warning | NetworkPolicy selector matches no pod template |
| KW011 | warning | Role/ClusterRole missing (only when roles scanned) |
| KW012 | error | Missing imagePullSecret |

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uvx semgrep --config p/default --error .
```

## Security

See [SECURITY.md](SECURITY.md). Report vulnerabilities privately to **Baysöz Labs** at <baysozlabs@proton.me>.

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See [LICENSE](LICENSE).
