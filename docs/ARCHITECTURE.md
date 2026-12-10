# Architecture — baysoz-k8swire

**Baysöz Labs** (<baysozlabs@proton.me>)

## Overview

`baysoz-k8swire` is a deterministic offline analyzer that builds an in-memory inventory of Kubernetes resources from YAML manifests and evaluates cross-reference integrity rules. It produces human, JSON, and SARIF 2.1.0 reports.

```
YAML files/dir
   |
   v
loader.py  --safe_load_all-->  Resource inventory (model.py)
   |
   v
analyzer.py --rules KW000..KW012-->  Findings
   |
   v
report.py  --text/json/sarif-->  stdout / file
   |
   v
cli.py     --exit code gate-->  CI / local use
```

## Modules

### `model.py`
Defines normalized data structures:
- `SourceLoc`: file/doc/kind/name/namespace identity for traceability.
- `Resource`: parsed K8s object with kind, metadata, labels, and raw dict.
- `Inventory`: resource collection with lookup helpers (`has`, `names`, `by_kind`).
- `Finding`: deterministic rule hit with severity, message, ref, field, help.

### `loader.py`
- Accepts file or directory.
- Collects `*.yaml`/`*.yml` recursively (sorted for determinism).
- Parses with `yaml.safe_load_all` (no unsafe object construction).
- Ignores empty/non-K8s docs.
- Normalizes metadata (name/namespace/labels).

### `analyzer.py`
Pure static analysis over `Inventory`. No I/O.

Rules:
- `KW000` duplicate resource identity (kind+namespace+name).
- `KW001` missing ConfigMap reference (env/valueFrom, envFrom, volumes, projected).
- `KW002` missing Secret reference (env/valueFrom, envFrom, volumes, projected, ingress TLS).
- `KW003` missing ServiceAccount reference (pod spec, RBAC subject warning when SAs are in scan).
- `KW004` missing PVC reference.
- `KW005` Service selector matches no pod template.
- `KW006` Ingress backend Service missing.
- `KW007` HPA scaleTargetRef missing.
- `KW008` PDB selector matches no pod template.
- `KW009` IngressClass missing (warning only when IngressClasses are present in scan).
- `KW010` NetworkPolicy podSelector matches no pod template.
- `KW011` Role/ClusterRole missing (warning only when roles of that kind are present).
- `KW012` imagePullSecret missing.

Selector matching uses `matchLabels` subset equality against pod template labels.

### `report.py`
- `render_text`: compact operator-facing report.
- `render_json`: machine-stable summary + findings.
- `render_sarif`: SARIF 2.1.0 with rule metadata, locations, logical locations.

### `cli.py`
- `scan <path>` command.
- `--format text|json|sarif`.
- `--output FILE`.
- `--fail-on error|warning|never`.
- Exit codes: `0` pass/no-gate, `1` findings tripped gate, `2` usage/load error.

## Determinism

- Files are discovered in sorted order.
- Findings are sorted by severity, rule, path, doc index, identity, field, message.
- JSON uses stable structure; SARIF rule emission follows first-seen order from sorted findings.

## Security Considerations

- No network, no subprocess execution, no templating evaluation.
- `yaml.safe_load_all` prevents arbitrary object instantiation.
- Minimal dependencies reduce supply-chain surface.
- Static gates (`ruff`, `semgrep`) enforced in CI.

## Extensibility

New rules should:
1. add a `KW###` constant and metadata in `report.py`;
2. implement pure check in `analyzer.py`;
3. add positive/negative tests;
4. document in README and CHANGELOG.

---
Built by **Baysöz Labs** (<baysozlabs@proton.me>).
