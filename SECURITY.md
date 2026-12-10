# Security Policy

**baysoz-k8swire** is maintained by **Baysöz Labs** (<baysozlabs@proton.me>).

## Supported Versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a Vulnerability

Report security issues privately to **Baysöz Labs** at <baysozlabs@proton.me>.
Include:
- affected version (`baysoz-k8swire --version`)
- reproduction manifests (sanitized)
- expected vs actual behavior
- impact assessment

Do not open public issues for unpatched vulnerabilities.

## Security Model

`baysoz-k8swire` is an offline static analyzer:
- It reads local YAML files only; it makes no network calls.
- It does not execute manifests, templates, or embedded code.
- It uses `yaml.safe_load_all` to avoid unsafe YAML deserialization.
- It emits deterministic reports suitable for CI gating.

## Limitations

- Static analysis cannot prove runtime cluster state; missing references may be satisfied by cluster-managed resources not included in the scan.
- Selector matching evaluates `matchLabels` (not full `matchExpressions`) in v0.1.
- Cross-cluster/external references (CRDs, external names, admission-injected resources) may require scan-scope tuning.
- A PASS result does not guarantee deployment safety.

## Supply Chain

- Minimal runtime dependency: `PyYAML`.
- CI enforces `ruff` and `semgrep` security/static gates.
- Releases should be built from tagged source with reproducible commands documented in README.

Baysöz Labs — <baysozlabs@proton.me>
