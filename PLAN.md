# Plan — baysoz-k8swire

**Baysöz Labs** (<baysozlabs@proton.me>)

## Objective
Ship a production-quality offline Kubernetes manifest cross-reference integrity oracle with deterministic CI gates.

## Delivered (v0.1.0)
- [x] Market research and architecture docs.
- [x] Python 3.13+ package with `uv`/setuptools build.
- [x] Manifest loader (safe YAML, multi-doc, deterministic file order).
- [x] Cross-reference analyzer rules KW000-KW012.
- [x] Text/JSON/SARIF 2.1.0 reporters.
- [x] CLI (`scan`, `--format`, `--output`, `--fail-on`, `--version`).
- [x] Pytest suite covering positive/negative/edge cases.
- [x] Ruff + Semgrep + pytest quality gates.
- [x] GitHub Actions CI.
- [x] Baysöz Labs attribution across public surfaces.

## Quality Gates
```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

## Next Iterations
- Add `matchExpressions` selector evaluation.
- Add cross-namespace reference checks for explicit refs.
- Add Helm-render helper integration (stdin / rendered dir workflows).
- Add rule suppression annotations (`k8swire.baysoz.io/ignore: KW00X`).
- Add config file for org-specific rule severity overrides.
- Add more resource refs: RoleBinding aggregation hints, IngressClass parameters, ServiceAccount secrets/imagePullSecrets inverse checks.

## Release Checklist
- [ ] All tests pass.
- [ ] Ruff clean.
- [ ] Semgrep clean.
- [ ] CLI smoke run captured.
- [ ] README includes real CLI output.
- [ ] Version/changelog aligned.
- [ ] Push to public GitHub repo.

Maintained by **Baysöz Labs** (<baysozlabs@proton.me>).
