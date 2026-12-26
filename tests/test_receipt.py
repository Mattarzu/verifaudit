"""Deterministic task receipts, offline verification and audit HTML."""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.__main__ import FormatError, main
from verifaudit.audit_html import render_audit_html
from verifaudit.receipt import RECEIPT_SCHEMA, attach_receipt, task_sha256, verify_receipt

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tasks" / "t01"


def copy(tmp_path: Path) -> Path:
    return shutil.copytree(FIXTURE, tmp_path / "t01")


def snapshot(root: Path) -> dict[str, bytes]:
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        files[path.relative_to(root).as_posix()] = path.read_bytes()
    return files


def canonical_digest(root: Path) -> str:
    entries = [("tarea.toml", (root / "tarea.toml").read_bytes())]
    for area in ("alternativas", "base", "mutantes", "referencia", "tests"):
        for path in (root / area).rglob("*"):
            if path.is_file() and not path.is_symlink():
                entries.append((path.relative_to(root).as_posix(), path.read_bytes()))
    hasher = hashlib.sha256()
    for relative, data in sorted(entries, key=lambda item: item[0].encode("utf-8")):
        path_bytes = relative.encode("utf-8")
        hasher.update(len(path_bytes).to_bytes(4, "big"))
        hasher.update(path_bytes)
        hasher.update(len(data).to_bytes(8, "big"))
        hasher.update(data)
    return hasher.hexdigest()


def cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "verifaudit", *args],
        cwd=cwd, capture_output=True, text=True, check=False, timeout=30,
    )


def flip_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[0] ^= 0x01
    path.write_bytes(data)


def test_task_sha256_is_deterministic_and_canonical():
    first = task_sha256(FIXTURE)
    second = task_sha256(FIXTURE)
    assert first == second == canonical_digest(FIXTURE)
    assert len(first) == 64
    assert first == first.lower()


def test_copied_tree_keeps_the_same_digest(tmp_path):
    task = copy(tmp_path)
    assert task_sha256(task) == task_sha256(FIXTURE)


@pytest.mark.parametrize("relative", [
    "tests/test_sample.py",
    "mutantes/absoluto/sample.py",
])
def test_one_byte_mutation_changes_digest(tmp_path, relative):
    task = copy(tmp_path)
    before = task_sha256(task)
    flip_byte(task / relative)
    assert task_sha256(task) != before


def test_symlink_in_task_is_rejected(tmp_path):
    task = copy(tmp_path)
    (task / "tests" / "alias.py").symlink_to(task / "base" / "sample.py")
    with pytest.raises(FormatError, match="enlaces simbólicos"):
        task_sha256(task)


def test_parent_traversal_in_task_path_is_rejected(tmp_path):
    task = copy(tmp_path)
    sneaky = tmp_path / "t01" / ".." / "t01"
    with pytest.raises(FormatError, match="\\.\\."):
        task_sha256(sneaky)
    assert task_sha256(task) == task_sha256(FIXTURE)


def assert_audit_exit(result, payload):
    assert (payload["status"], result.returncode) in {("sana", 0), ("no_evaluable", 3)}, result.stderr


def test_audit_json_includes_receipt_without_dropping_fields():
    result = cli("audit", str(FIXTURE))
    payload = json.loads(result.stdout)
    assert_audit_exit(result, payload)
    assert "findings" in payload
    assert payload["receipt_schema"] == RECEIPT_SCHEMA
    assert payload["task_sha256"] == task_sha256(FIXTURE)
    default = cli("audit", str(FIXTURE), "--format", "json")
    assert_audit_exit(default, json.loads(default.stdout))
    assert json.loads(default.stdout)["task_sha256"] == payload["task_sha256"]


def test_verify_receipt_match_modified_and_invalid(tmp_path):
    task = copy(tmp_path)
    report = tmp_path / "report.json"
    audited = cli("audit", str(task))
    assert_audit_exit(audited, json.loads(audited.stdout))
    report.write_text(audited.stdout, encoding="utf-8")
    matched = cli("verify-receipt", str(task), str(report))
    assert matched.returncode == 0, matched.stderr
    assert verify_receipt(task, report) is True

    flip_byte(task / "tests" / "test_sample.py")
    changed = cli("verify-receipt", str(task), str(report))
    assert changed.returncode == 1
    assert "no coincide" in changed.stderr
    assert verify_receipt(task, report) is False

    invalid = tmp_path / "broken.json"
    invalid.write_text("{", encoding="utf-8")
    broken = cli("verify-receipt", str(FIXTURE), str(invalid))
    assert broken.returncode == 2
    assert broken.stdout == ""
    assert "Error de formato:" in broken.stderr

    missing_fields = tmp_path / "empty.json"
    missing_fields.write_text("{}", encoding="utf-8")
    empty = cli("verify-receipt", str(FIXTURE), str(missing_fields))
    assert empty.returncode == 2


def test_verify_receipt_rejects_symlink_report(tmp_path):
    task = copy(tmp_path)
    report = tmp_path / "report.json"
    report.write_text(cli("audit", str(task)).stdout, encoding="utf-8")
    link = tmp_path / "alias.json"
    link.symlink_to(report)
    result = cli("verify-receipt", str(task), str(link))
    assert result.returncode == 2
    assert "enlaces simbólicos" in result.stderr


def test_audit_html_escapes_payload_and_includes_receipt():
    payload = {
        "status": "hallazgos",
        "task_sha256": "ab" * 32,
        "receipt_schema": RECEIPT_SCHEMA,
        "findings": [{
            "cause": "verificador_debil",
            "category": "mutantes",
            "name": "<script>alert(1)</script>",
            "detail": "\"onclick=alert(1)\" & café",
        }],
        "candidates": [{
            "category": "referencia",
            "name": "referencia",
            "status": "pass",
            "reason": "<img src=x onerror=alert(1)>",
            "trials": ["pass"],
        }],
    }
    document = render_audit_html(payload)
    assert "<script>alert(1)</script>" not in document
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in document
    assert "<img src=x" not in document
    assert "hallazgos" in document
    assert payload["task_sha256"] in document
    assert "cdn" not in document.lower()
    assert "http://" not in document and "https://" not in document
    assert "default-src 'none'" in document


def test_audit_html_cli_includes_verdict_and_does_not_modify_task(tmp_path):
    task = copy(tmp_path)
    before = snapshot(task)
    result = cli("audit", str(task), "--format", "html")
    document = result.stdout
    payload = json.loads(cli("audit", str(task)).stdout)
    assert_audit_exit(result, payload)
    assert payload["status"] in document
    assert payload["task_sha256"] in document
    assert RECEIPT_SCHEMA in document
    assert "<!doctype html>" in document.lower()
    assert snapshot(task) == before
    assert not (task / "report.html").exists()


def test_audit_html_cli_escapes_injected_finding(monkeypatch, tmp_path, capsys):
    from verifaudit.audit import AuditResult, Finding

    task = copy(tmp_path)
    finding = Finding("verificador_debil", "mutantes", "<svg/onload=alert(1)>", "<b>x</b>")
    monkeypatch.setattr(
        "verifaudit.audit.audit_task",
        lambda *a, **k: AuditResult("hallazgos", (finding,)),
    )
    assert main(["audit", str(task), "--format", "html"]) == 0
    document = capsys.readouterr().out
    assert "<svg/onload=alert(1)>" not in document
    assert "&lt;svg/onload=alert(1)&gt;" in document
    assert "<b>x</b>" not in document
    assert "&lt;b&gt;x&lt;/b&gt;" in document
    assert task_sha256(task) in document


def test_attach_receipt_preserves_existing_keys():
    payload = attach_receipt({"status": "sana", "findings": ()}, FIXTURE)
    assert payload["status"] == "sana"
    assert payload["findings"] == ()
    assert payload["task_sha256"] == task_sha256(FIXTURE)
