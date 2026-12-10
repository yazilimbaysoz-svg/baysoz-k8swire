import json
from pathlib import Path

from baysoz_k8swire.cli import main


def _write(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return p


def test_cli_clean_exit_zero(tmp_path: Path, capsys) -> None:
    _write(
        tmp_path,
        "ok.yaml",
        """
apiVersion: v1
kind: ConfigMap
metadata: {name: cfg, namespace: ns}
data: {a: b}
---
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: busybox
      envFrom:
        - configMapRef: {name: cfg}
""",
    )
    code = main(["scan", str(tmp_path)])
    out = capsys.readouterr().out
    assert code == 0
    assert "PASS" in out
    assert "Baysöz Labs" in out


def test_cli_fails_on_error_and_json_output(tmp_path: Path, capsys) -> None:
    _write(
        tmp_path,
        "bad.yaml",
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: busybox
      envFrom:
        - configMapRef: {name: missing}
""",
    )
    code = main(["scan", str(tmp_path), "--format", "json"])
    out = capsys.readouterr().out
    assert code == 1
    data = json.loads(out)
    assert data["summary"]["findings_total"] == 1
    assert data["summary"]["by_severity"]["error"] == 1
    assert data["findings"][0]["rule_id"] == "KW001"
    assert data["summary"]["vendor"] == "Baysöz Labs <baysozlabs@proton.me>"


def test_cli_sarif_output_structure(tmp_path: Path, capsys) -> None:
    _write(
        tmp_path,
        "bad.yaml",
        """
apiVersion: apps/v1
kind: Deployment
metadata: {name: api, namespace: ns}
spec:
  selector: {matchLabels: {app: api}}
  template:
    metadata:
      labels: {app: api}
    spec:
      containers:
        - name: c
          image: x
          env:
            - name: A
              valueFrom:
                secretKeyRef: {name: nope, key: k}
""",
    )
    code = main(["scan", str(tmp_path), "--format", "sarif"])
    out = capsys.readouterr().out
    assert code == 1
    sarif = json.loads(out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-k8swire"
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert run["results"][0]["ruleId"] == "KW002"
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("bad.yaml")


def test_cli_output_file_and_fail_on_never(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "bad.yaml",
        """
apiVersion: v1
kind: Pod
metadata: {name: p, namespace: ns}
spec:
  containers:
    - name: c
      image: busybox
      envFrom:
        - configMapRef: {name: missing}
""",
    )
    out_path = tmp_path / "out.txt"
    code = main(["scan", str(tmp_path), "--output", str(out_path), "--fail-on", "never"])
    assert code == 0
    text = out_path.read_text(encoding="utf-8")
    assert "KW001" in text
    assert "Baysöz Labs" in text


def test_cli_version(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as e:
        assert e.code == 0
    out = capsys.readouterr().out
    assert "baysoz-k8swire" in out
    assert "Baysöz Labs <baysozlabs@proton.me>" in out
