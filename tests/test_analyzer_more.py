from pathlib import Path

from baysoz_k8swire.analyzer import analyze
from baysoz_k8swire.loader import load_path


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def _rule_ids(findings):
    return [f.rule_id for f in findings]


def test_networkpolicy_selector_mismatch(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "np.yaml",
        """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: api, namespace: prod}
spec:
  podSelector:
    matchLabels: {app: api}
  policyTypes: [Ingress]
""",
    )
    _write(
        tmp_path,
        "deploy.yaml",
        """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers: [{name: c, image: nginx}]
""",
    )
    findings = analyze(load_path(tmp_path))
    assert _rule_ids(findings) == ["KW010"]


def test_networkpolicy_empty_selector_matches_all_is_ok(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "np.yaml",
        """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: deny-all, namespace: prod}
spec:
  podSelector: {}
  policyTypes: [Ingress]
""",
    )
    assert analyze(load_path(tmp_path)) == []


def test_rbac_missing_role_and_subject_warning_when_known(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "rbac.yaml",
        """
apiVersion: v1
kind: ServiceAccount
metadata: {name: existing, namespace: prod}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: reader, namespace: prod}
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: bind, namespace: prod}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: missing-role
subjects:
  - kind: ServiceAccount
    name: missing-sa
    namespace: prod
""",
    )
    findings = analyze(load_path(tmp_path))
    ids = _rule_ids(findings)
    # KW011 for missing role (roles exist in scan) and KW003 warning for missing SA (SAs exist)
    assert "KW011" in ids
    assert "KW003" in ids
    sa_finding = [f for f in findings if f.rule_id == "KW003"][0]
    assert sa_finding.severity == "warning"


def test_rbac_not_flagged_when_no_roles_or_sas_in_scan(tmp_path: Path) -> None:
    # Avoid noisy false positives when scanning only bindings
    _write(
        tmp_path,
        "rbac.yaml",
        """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: bind}
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: some-sa
    namespace: kube-system
""",
    )
    assert analyze(load_path(tmp_path)) == []


def test_duplicate_resource_identity(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "a.yaml",
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: cm, namespace: prod}
data: {a: "1"}
""",
    )
    _write(
        tmp_path,
        "b.yaml",
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: cm, namespace: prod}
data: {a: "2"}
""",
    )
    findings = analyze(load_path(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule_id == "KW000"


def test_missing_pvc_reference(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "sts.yaml",
        """
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: db, namespace: prod}
spec:
  selector: {matchLabels: {app: db}}
  serviceName: db
  template:
    metadata:
      labels: {app: db}
    spec:
      containers:
        - name: db
          image: postgres:16
          volumeMounts:
            - name: data
              mountPath: /var/lib/postgresql/data
      volumes:
        - name: data
          persistentVolumeClaim:
            claimName: db-data
""",
    )
    findings = analyze(load_path(tmp_path))
    assert [f.rule_id for f in findings] == ["KW004"]


def test_namespace_isolation(tmp_path: Path) -> None:
    # secret exists but in different namespace -> should be flagged
    _write(
        tmp_path,
        "resources.yaml",
        """
apiVersion: v1
kind: Secret
metadata: {name: db-secret, namespace: staging}
type: Opaque
stringData: {p: x}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata:
      labels: {app: api}
    spec:
      containers:
        - name: api
          image: example/api:1.0
          env:
            - name: P
              valueFrom:
                secretKeyRef: {name: db-secret, key: p}
""",
    )
    findings = analyze(load_path(tmp_path))
    assert [f.rule_id for f in findings] == ["KW002"]


def test_ingressclass_warning_only_when_classes_scanned(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "ing.yaml",
        """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: prod}
spec:
  ingressClassName: nginx
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: {name: web, port: {number: 80}}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: prod}
spec:
  selector: {app: web}
  ports: [{port: 80}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: prod}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers: [{name: web, image: nginx}]
""",
    )
    # no IngressClass resources in scan -> no KW009
    findings = analyze(load_path(tmp_path))
    assert "KW009" not in _rule_ids(findings)

    # add an unrelated IngressClass so scan is "cluster-aware" then missing class should warn
    _write(
        tmp_path,
        "ic.yaml",
        """
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: traefik}
spec:
  controller: traefik.io/ingress-controller
""",
    )
    findings2 = analyze(load_path(tmp_path))
    assert "KW009" in _rule_ids(findings2)
