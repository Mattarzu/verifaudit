"""Offline receipt-verify: strict files, digest, tamper metadata, CLI exits."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.__main__ import MAX_BYTES, main
from verifaudit.receipt_verify import (
    VERIFY_SCHEMA,
    canonical_receipt_digest,
    verify_receipts,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "receipt_verify"


def cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "verifaudit", *args],
        cwd=cwd, capture_output=True, text=True, check=False, timeout=30,
    )


def invoke(capsys, *args: str):
    try:
        rc = main(list(args))
    except SystemExit as exc:
        rc = exc.code
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_canonical_digest_ignores_receipt_sha256_and_is_stable():
    payload = json.loads((FIXTURES / "clean.json").read_text(encoding="utf-8"))
    first = canonical_receipt_digest(payload)
    payload["receipt_sha256"] = "0" * 64
    assert canonical_receipt_digest(payload) == first
    assert first == json.loads((FIXTURES / "clean.json").read_text())["receipt_sha256"]
    assert first == hashlib.sha256(
        json.dumps(
            {k: v for k, v in json.loads((FIXTURES / "clean.json").read_text()).items()
             if k != "receipt_sha256"},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()


def test_clean_and_legacy_receipts_verify():
    result = verify_receipts([FIXTURES / "clean.json", FIXTURES / "clean-legacy.json",
                              FIXTURES / "clean-tamper.json"])
    assert result["schema"] == VERIFY_SCHEMA
    assert result["ok"] is True
    assert [row["status"] for row in result["receipts"]] == ["valid", "valid", "valid"]
    assert all(row["clean"] is True for row in result["receipts"])
    encoded = json.dumps(result, ensure_ascii=False, sort_keys=True)
    assert "timestamp" not in encoded
    assert str(ROOT) not in encoded


def test_tampered_digest_is_integrity_failure():
    result = verify_receipts([FIXTURES / "tampered-digest.json"])
    assert result["ok"] is False
    assert result["receipts"][0]["status"] == "digest_mismatch"
    assert result["receipts"][0]["clean"] is False


def test_blocking_tamper_is_not_clean():
    result = verify_receipts([FIXTURES / "blocking-tamper.json"])
    assert result["ok"] is False
    assert result["receipts"][0]["status"] == "blocking_tamper"
    assert result["receipts"][0]["tamper"]["blocking"] == 1


def test_cli_clean_json_and_md_are_deterministic(capsys):
    rc, out, err = invoke(capsys, "receipt-verify", str(FIXTURES / "clean.json"))
    assert (rc, err) == (0, "")
    payload = json.loads(out)
    assert payload["schema"] == VERIFY_SCHEMA
    assert payload["ok"] is True
    again = invoke(capsys, "receipt-verify", "--format", "json", str(FIXTURES / "clean.json"))
    assert again == (rc, out, err)
    md = invoke(capsys, "receipt-verify", "--format", "md", str(FIXTURES / "clean.json"))
    assert md[0] == 0 and md[2] == ""
    assert md[1].startswith("# verifaudit receipt-verify")
    assert invoke(capsys, "receipt-verify", "--format", "md", str(FIXTURES / "clean.json")) == md
    assert "T" not in md[1] or "receipt" in md[1]
    assert str(FIXTURES.resolve()) not in out
    assert str(FIXTURES.resolve()) not in md[1]


def test_cli_exit_codes_for_digest_and_blocking(capsys):
    digest = invoke(capsys, "receipt-verify", str(FIXTURES / "tampered-digest.json"))
    assert digest[0] == 1
    assert digest[2] == ""
    blocked = invoke(capsys, "receipt-verify", str(FIXTURES / "blocking-tamper.json"))
    assert blocked[0] == 1
    mixed = invoke(
        capsys, "receipt-verify",
        str(FIXTURES / "clean.json"), str(FIXTURES / "tampered-digest.json"),
    )
    assert mixed[0] == 1


@pytest.mark.parametrize("kind", ["symlink", "ancestor", "fifo", "large", "utf8", "json", "schema"])
def test_cli_rejects_unreadable_invalid_symlink_oversized(tmp_path, kind):
    target = tmp_path / "receipt.json"
    target.write_bytes((FIXTURES / "clean.json").read_bytes())
    path = target
    if kind == "symlink":
        path = tmp_path / "alias.json"
        path.symlink_to(target)
    elif kind == "ancestor":
        actual = tmp_path / "actual"
        actual.mkdir()
        target.rename(actual / target.name)
        link = tmp_path / "alias"
        link.symlink_to(actual, target_is_directory=True)
        path = link / target.name
    elif kind == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif kind == "large":
        path.write_bytes(b" " * (MAX_BYTES + 1))
    elif kind == "utf8":
        path.write_bytes(b"\xff")
    elif kind == "json":
        path.write_text("{", encoding="utf-8")
    elif kind == "schema":
        path.write_text("{}", encoding="utf-8")
    result = cli("receipt-verify", str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr


def test_cli_parent_traversal_is_rejected(tmp_path):
    target = tmp_path / "receipt.json"
    target.write_bytes((FIXTURES / "clean.json").read_bytes())
    sneaky = tmp_path / ".." / tmp_path.name / "receipt.json"
    result = cli("receipt-verify", str(sneaky))
    assert result.returncode == 2
    assert result.stdout == ""


def test_exact_byte_limit_is_accepted(tmp_path):
    path = tmp_path / "boundary.json"
    path.write_bytes((FIXTURES / "clean-legacy.json").read_bytes().ljust(MAX_BYTES, b" "))
    result = cli("receipt-verify", str(path))
    assert result.returncode == 0, result.stderr


def test_markdown_escapes_pipes_and_newlines(capsys):
    rc, out, err = invoke(
        capsys, "receipt-verify", "--format", "md", str(FIXTURES / "xss.json"),
    )
    assert (rc, err) == (0, "")
    assert "\\|" in out
    assert "|\nnewline" not in out
    table_lines = [line for line in out.splitlines() if line.startswith("|")]
    assert table_lines
    assert all("\n" not in line for line in table_lines)


def test_existing_audit_receipt_still_verifies_against_task(tmp_path):
    audited = cli("audit", str(ROOT / "tasks" / "t01"))
    assert (json.loads(audited.stdout)["status"], audited.returncode) in {("sana", 0), ("no_evaluable", 3)}
    report = tmp_path / "report.json"
    report.write_text(audited.stdout, encoding="utf-8")
    verified = cli("verify-receipt", str(ROOT / "tasks" / "t01"), str(report))
    assert verified.returncode == 0, verified.stderr
    files = cli("receipt-verify", str(report))
    assert files.returncode == 0, files.stderr
    payload = json.loads(files.stdout)
    assert payload["ok"] is True
    assert payload["receipts"][0]["task_sha256"] == json.loads(audited.stdout)["task_sha256"]
