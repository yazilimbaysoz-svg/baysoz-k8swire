# Changelog

All notable changes to **baysoz-k8swire** are documented here.

Maintained by **Baysöz Labs** (<baysozlabs@proton.me>).

## [0.1.0] - 2026-12-10

### Added
- Initial release of `baysoz-k8swire` by Baysöz Labs.
- Offline Kubernetes manifest cross-reference integrity analysis for YAML files/directories.
- Rules for missing ConfigMap/Secret/ServiceAccount/PVC/imagePullSecret references.
- Rules for Service, PDB, and NetworkPolicy selector mismatches.
- Rules for Ingress backend Service/TLS Secret/IngressClass references.
- Rule for HPA `scaleTargetRef` missing targets.
- RBAC Role/ClusterRole/subject ServiceAccount reference warnings (scan-aware).
- Duplicate resource identity detection.
- Deterministic text, JSON, and SARIF 2.1.0 outputs.
- CLI with `--fail-on` severity gate for CI.
- Pytest suite and GitHub Actions CI workflow.
