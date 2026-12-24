"""Offline consolidated receipt report contract and boundary cases."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from verifaudit.__main__ import MAX_BYTES
from verifaudit.receipt_bundle import MAX_RECEIPTS, SCHEMA
from verifaudit.receipt_verify import inspect_receipt

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "receipt_bundle"
CLEAN = (FIXTURES / "clean" / "a-clean.json").read_bytes()


def cli(path, fmt="json"):
    return subprocess.run([sys.executable, "-B", "-m", "verifaudit", "receipt-bundle",
                           str(path), "--format", fmt], cwd=ROOT, capture_output=True,
                          check=False, timeout=15)


def put(dir, name="a.json", data=CLEAN):
    target = dir / name
    target.write_bytes(data)
    return target


def test_clean_legacy_and_declared_digest():
    result = cli(FIXTURES / "clean")
    assert result.returncode == 0 and result.stderr == b""
    report = json.loads(result.stdout)
    assert report["schema"] == SCHEMA
    assert report["ok"] is True
    assert report["summary"] == {"total": 2, "valid_clean": 2, "failed_integrity": 0,
                                 "blocking_tamper": 0, "invalid_input": 0}
    assert [row["digest_declared"] for row in report["receipts"]] == [True, False]
    for row in report["receipts"]:
        original = inspect_receipt(FIXTURES / "clean" / row["file"])
        assert row["receipt_sha256"] == original["receipt_sha256"]
        assert row["task_sha256"] == original["task_sha256"]
        assert row["status"] == "valid_clean"


def test_mixed_report_counts_and_invalid_precedence():
    result = cli(FIXTURES / "mixed")
    assert result.returncode == 2 and result.stderr == b""
    report = json.loads(result.stdout)
    assert report["ok"] is False
    assert report["summary"] == {"total": 4, "valid_clean": 1, "failed_integrity": 1,
                                 "blocking_tamper": 1, "invalid_input": 1}
    assert [row["status"] for row in report["receipts"]] == [
        "valid_clean", "blocking_tamper", "failed_integrity", "invalid_input"]
    assert report["receipts"][1]["blocking_findings"] == 1
    assert report["receipts"][2]["verification_status"] == "digest_mismatch"
    assert report["receipts"][3]["receipt_sha256"] is None


@pytest.mark.parametrize("file", ["b-blocking.json", "c-digest.json"])
def test_blocking_or_integrity_returns_one(tmp_path, file):
    put(tmp_path, "ok.json")
    put(tmp_path, file, (FIXTURES / "mixed" / file).read_bytes())
    assert cli(tmp_path).returncode == 1


def test_integrity_error_without_declared_digest(tmp_path):
    payload = json.loads(CLEAN)
    payload.pop("receipt_sha256")
    payload["status"] = "hallazgos"
    put(tmp_path, data=json.dumps(payload).encode())
    result = cli(tmp_path)
    assert result.returncode == 1
    row = json.loads(result.stdout)["receipts"][0]
    assert row["status"] == "failed_integrity" and row["verification_status"] == "integrity_failure"
    assert "status_mismatch" in row["integrity_errors"]


@pytest.mark.parametrize("fmt", ["json", "md", "html"])
def test_deterministic_sort_relative_names_and_input_unchanged(tmp_path, fmt):
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir(); second.mkdir()
    names = ["z.json", "Á.json", "a.json"]
    for n in names: put(first, n)
    for n in reversed(names): put(second, n)
    (first / "notes.txt").write_text("ignored")
    (first / "nested").mkdir()
    put(first / "nested")
    def manifest(root):
        return {str(p.relative_to(root)): (p.stat().st_mtime_ns, hashlib.sha256(p.read_bytes()).hexdigest())
                for p in root.rglob("*") if p.is_file()}
    before = manifest(first)
    a, b, c = cli(first, fmt), cli(second, fmt), cli(first, fmt)
    assert a.returncode == b.returncode == c.returncode == 0
    assert a.stdout == b.stdout == c.stdout
    assert a.stderr == b.stderr == c.stderr == b""
    assert str(tmp_path).encode() not in a.stdout
    assert manifest(first) == before
    if fmt == "json":
        assert [r["file"] for r in json.loads(a.stdout)["receipts"]] == ["a.json", "z.json", "Á.json"]


@pytest.mark.parametrize("kind", ["symlink", "ancestor", "missing", "file", "traversal"])
def test_bad_directory_returns_two_no_report(tmp_path, kind):
    dir = tmp_path / "actual"; dir.mkdir(); put(dir)
    if kind == "symlink":
        path = tmp_path / "link"; path.symlink_to(dir, target_is_directory=True)
    elif kind == "ancestor":
        path = tmp_path / "link"; path.symlink_to(dir, target_is_directory=True)
        (dir / "child").mkdir(); path = path / "child"
    elif kind == "missing": path = tmp_path / "no"
    elif kind == "file": path = dir / "a.json"
    else: path = dir / ".." / "actual"
    result = cli(path)
    assert result.returncode == 2 and result.stdout == b"" and result.stderr
    assert str(tmp_path).encode() not in result.stderr


@pytest.mark.parametrize("kind", ["symlink", "broken", "fifo", "directory", "oversized", "utf8", "duplicate", "schema"])
def test_invalid_member_is_reported_and_never_followed(tmp_path, kind):
    put(tmp_path, "ok.json")
    target = tmp_path / "bad.json"
    if kind == "symlink": target.symlink_to(tmp_path / "ok.json")
    elif kind == "broken": target.symlink_to(tmp_path / "missing")
    elif kind == "fifo": os.mkfifo(target)
    elif kind == "directory": target.mkdir()
    elif kind == "oversized": target.write_bytes(b" " * (MAX_BYTES + 1))
    elif kind == "utf8": target.write_bytes(b"\xff")
    elif kind == "duplicate": target.write_bytes(b'{"status":1,"status":2}')
    else: target.write_bytes(b"{}")
    result = cli(tmp_path)
    assert result.returncode == 2
    rows = json.loads(result.stdout)["receipts"]
    assert [(r["file"], r["status"]) for r in rows] == [("bad.json", "invalid_input"), ("ok.json", "valid_clean")]


def test_empty_and_exact_limits(tmp_path):
    empty = cli(tmp_path)
    assert empty.returncode == 2 and json.loads(empty.stdout)["summary"]["total"] == 0
    put(tmp_path, "boundary.json", CLEAN.ljust(MAX_BYTES, b" "))
    assert cli(tmp_path).returncode == 0
    # Reach the count boundary with small valid legacy fixtures.
    legacy = (FIXTURES / "clean" / "b-legacy.json").read_bytes()
    for i in range(MAX_RECEIPTS - 1): put(tmp_path, f"{i:03}.json", legacy)
    result = cli(tmp_path)
    assert result.returncode == 0 and json.loads(result.stdout)["summary"]["total"] == MAX_RECEIPTS
    put(tmp_path, "too-many.json", legacy)
    result = cli(tmp_path)
    assert result.returncode == 2 and not result.stdout


def test_unsafe_filename_is_plain_text_not_markup(tmp_path):
    name = '<script> | [link](javascript:alert(1))\n".json'
    put(tmp_path, name)
    json_result, md, html = [cli(tmp_path, fmt) for fmt in ("json", "md", "html")]
    assert json_result.returncode == md.returncode == html.returncode == 0
    assert json.loads(json_result.stdout)["receipts"][0]["file"] == name
    assert b"\\|" in md.stdout and b"<script>" not in md.stdout
    assert b"[link](javascript:" not in md.stdout
    assert b"&lt;script&gt;" in html.stdout and b"<script>" not in html.stdout
    assert b"javascript:" not in html.stdout
    class Tags(HTMLParser):
        def handle_starttag(self, tag, attrs):
            assert tag not in {"script", "iframe", "object", "a", "img", "link"}
            assert not any(k in {"href", "src"} or k.startswith("on") for k, _ in attrs)
    Tags().feed(html.stdout.decode())


def test_help_and_unknown_format():
    cmd = [sys.executable, "-B", "-m", "verifaudit", "receipt-bundle"]
    help = subprocess.run([*cmd, "--help"], cwd=ROOT, capture_output=True, check=False)
    assert help.returncode == 0 and b"--format {json,md,html}" in help.stdout
    bad = cli(FIXTURES / "clean", "xml")
    assert bad.returncode == 2 and not bad.stdout
