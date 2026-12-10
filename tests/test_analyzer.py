from pathlib import Path

from baysoz_k8swire.analyzer import analyze
from baysoz_k8swire.loader import load_path


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def _rule_ids(findings):
    return [f.rule_id for f in findings]


def test_missing_configmap_secret_and_serviceaccount_refs(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "deploy.yaml",
        """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: prod
spec:
  selector:
    matchLabels: {app: api}
  template:
    metadata:
      labels: {app: api}
    spec:
      serviceAccountName: api-sa
      imagePullSecrets:
        - name: regcred
      volumes:
        - name: cfg
          configMap:
            name: app-config
        - name: sec
          secret:
            secretName: app-secret
      containers:
        - name: api
          image: ghcr.io/example/api:1.0.0
          env:
            - name: DB_PASS
              valueFrom:
                secretKeyRef:
                  name: db-secret
                  key: password
            - name: MODE
              valueFrom:
                configMapKeyRef:
                  name: mode-config
                  key: mode
          envFrom:
            - configMapRef:
                name: env-config
            - secretRef:
                name: env-secret
""",
    )
    findings = analyze(load_path(tmp_path))
    ids = _rule_ids(findings)
    assert "KW001" in ids  # configmap refs
    assert "KW002" in ids  # secret refs
    assert "KW003" in ids  # serviceaccount
    assert "KW012" in ids  # imagePullSecret
    # specific counts: 3 configmap refs + 3 secret refs + 1 sa + 1 imagePullSecret
    assert ids.count("KW001") == 3
    assert ids.count("KW002") == 3
    assert ids.count("KW003") == 1
    assert ids.count("KW012") == 1


def test_no_false_positive_when_refs_exist(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "all.yaml",
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: app-config, namespace: prod}
data: {a: b}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: mode-config, namespace: prod}
data: {m: x}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: env-config, namespace: prod}
data: {m: x}
---
apiVersion: v1
kind: Secret
metadata: {name: app-secret, namespace: prod}
type: Opaque
stringData: {k: v}
---
apiVersion: v1
kind: Secret
metadata: {name: db-secret, namespace: prod}
type: Opaque
stringData: {k: v}
---
apiVersion: v1
kind: Secret
metadata: {name: env-secret, namespace: prod}
type: Opaque
stringData: {k: v}
---
apiVersion: v1
kind: Secret
metadata: {name: regcred, namespace: prod}
type: kubernetes.io/dockerconfigjson
data: {".dockerconfigjson": "e30="}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: api-sa, namespace: prod}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: prod}
spec:
  selector:
    matchLabels: {app: api}
  template:
    metadata:
      labels: {app: api}
    spec:
      serviceAccountName: api-sa
      imagePullSecrets:
        - name: regcred
      volumes:
        - name: cfg
          configMap: {name: app-config}
        - name: sec
          secret: {secretName: app-secret}
      containers:
        - name: api
          image: example/api:1.0.0
          env:
            - name: DB_PASS
              valueFrom:
                secretKeyRef: {name: db-secret, key: password}
            - name: MODE
              valueFrom:
                configMapKeyRef: {name: mode-config, key: mode}
          envFrom:
            - configMapRef: {name: env-config}
            - secretRef: {name: env-secret}
""",
    )
    findings = analyze(load_path(tmp_path))
    assert findings == []


def test_optional_refs_are_not_flagged(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "pod.yaml",
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: busybox
      env:
        - name: A
          valueFrom:
            configMapKeyRef: {name: maybe, key: k, optional: true}
        - name: B
          valueFrom:
            secretKeyRef: {name: maybe-s, key: k, optional: true}
      envFrom:
        - configMapRef: {name: maybe2, optional: true}
        - secretRef: {name: maybe-s2, optional: true}
  volumes:
    - name: c1
      configMap: {name: cm-opt, optional: true}
    - name: s1
      secret: {secretName: sec-opt, optional: true}
""",
    )
    findings = analyze(load_path(tmp_path))
    assert findings == []


def test_service_selector_mismatch_and_match(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "svc-bad.yaml",
        """
apiVersion: v1
kind: Service
metadata: {name: api, namespace: prod}
spec:
  selector: {app: api}
  ports: [{port: 80, targetPort: 8080}]
""",
    )
    _write(
        tmp_path,
        "deploy.yaml",
        """
apiVersion: apps/v1
kind: Deployment
metadata: {name: other, namespace: prod}
spec:
  selector: {matchLabels: {app: other}}
  template:
    metadata:
      labels: {app: other}
    spec:
      containers:
        - name: c
          image: nginx
""",
    )
    findings = analyze(load_path(tmp_path))
    assert [f.rule_id for f in findings] == ["KW005"]

    # fix: add matching deployment
    _write(
        tmp_path,
        "deploy2.yaml",
        """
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
        - name: c
          image: nginx
""",
    )
    findings2 = analyze(load_path(tmp_path))
    assert findings2 == []


def test_service_without_selector_is_ignored(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "svc.yaml",
        """
apiVersion: v1
kind: Service
metadata: {name: external, namespace: prod}
spec:
  type: ExternalName
  externalName: db.example.com
""",
    )
    assert analyze(load_path(tmp_path)) == []


def test_ingress_backend_missing_service_and_tls_secret(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "ing.yaml",
        """
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: web, namespace: prod}
spec:
  tls:
    - hosts: [example.com]
      secretName: web-tls
  rules:
    - host: example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: web-svc
                port: {number: 80}
""",
    )
    findings = analyze(load_path(tmp_path))
    ids = _rule_ids(findings)
    assert "KW006" in ids
    assert "KW002" in ids


def test_hpa_missing_target(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "hpa.yaml",
        """
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: api, namespace: prod}
spec:
  scaleTargetRef:
    apiVersion: apps/v1
    kind: Deployment
    name: api
  minReplicas: 1
  maxReplicas: 5
""",
    )
    findings = analyze(load_path(tmp_path))
    assert len(findings) == 1
    assert findings[0].rule_id == "KW007"
    assert findings[0].ref_name == "api"


def test_pdb_selector_mismatch(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "pdb.yaml",
        """
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: api, namespace: prod}
spec:
  minAvailable: 1
  selector:
    matchLabels: {app: api}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: other, namespace: prod}
spec:
  selector: {matchLabels: {app: other}}
  template:
    metadata:
      labels: {app: other}
    spec:
      containers: [{name: c, image: nginx}]
""",
    )
    findings = analyze(load_path(tmp_path))
    assert [f.rule_id for f in findings] == ["KW008"]
