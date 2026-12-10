from pathlib import Path

from baysoz_k8swire.loader import load_path


def test_load_directory_ignores_non_yaml_and_empty_docs(tmp_path: Path) -> None:
    (tmp_path / "a.yaml").write_text(
        "---\n# empty\n---\n"
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cfg\n  namespace: apps\n"
        "data:\n  k: v\n",
        encoding="utf-8",
    )
    (tmp_path / "notes.txt").write_text("ignore me", encoding="utf-8")
    (tmp_path / "b.yml").write_text(
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s1\ntype: Opaque\nstringData:\n  p: x\n",
        encoding="utf-8",
    )
    inv = load_path(tmp_path)
    names = {(r.kind, r.name, r.namespace) for r in inv.resources}
    assert ("ConfigMap", "cfg", "apps") in names
    assert ("Secret", "s1", None) in names
    assert len(inv.resources) == 2


def test_load_invalid_non_k8s_docs_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "x.yaml").write_text("foo: bar\n---\n- a\n- b\n", encoding="utf-8")
    inv = load_path(tmp_path)
    assert inv.resources == []
