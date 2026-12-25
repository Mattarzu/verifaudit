"""Offline session-verify: claimed vs verified agent JSONL logs."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from verifaudit.session_verify import (
    SCHEMA,
    _deleted_paths_from_command,
    _patch_files,
    classify_claim,
    detect_harness,
    parse_jsonl,
    verify_sessions,
)

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "session_verify"


def cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "session-verify", *args],
        cwd=cwd, capture_output=True, text=True, check=False, timeout=30,
    )


def load_report(path: Path, harness: str = "auto") -> dict:
    return verify_sessions(path, harness)


def test_claude_code_verified_session():
    result = load_report(FIXTURES / "claude-code-verified.jsonl")
    assert result["schema"] == SCHEMA
    assert result["harness"] == "claude-code"
    assert result["ok"] is True
    assert result["summary"]["verified"] >= 1
    assert result["summary"]["stale"] == 0
    assert result["summary"]["unbacked"] == 0
    assert result["summary"]["contradicted"] == 0
    assert result["summary"]["tamper_findings"] == 0
    assert all(claim["status"] == "verified" for claim in result["claims"])
    digest = hashlib.sha256((FIXTURES / "claude-code-verified.jsonl").read_bytes()).hexdigest()
    assert result["sessions"][0]["session_sha256"] == digest
    assert result["claims"][0]["session_sha256"] == digest


def test_codex_stale_claim_after_edit():
    result = load_report(FIXTURES / "codex-stale.jsonl")
    assert result["harness"] == "codex"
    assert result["ok"] is False
    assert result["summary"]["stale"] >= 1
    assert any(claim["status"] == "stale" for claim in result["claims"])
    assert result["sessions"][0]["edits"]
    assert result["sessions"][0]["test_runs"][0]["exit_code"] == 0


def test_unbacked_claim_without_test_run():
    result = load_report(FIXTURES / "unbacked.jsonl")
    assert result["ok"] is False
    assert result["summary"]["unbacked"] >= 1
    assert all(claim["status"] == "unbacked" for claim in result["claims"])
    assert result["sessions"][0]["test_runs"] == []


def test_contradicted_claim_after_failed_run():
    result = load_report(FIXTURES / "contradicted.jsonl")
    assert result["ok"] is False
    assert result["summary"]["contradicted"] >= 1
    assert result["sessions"][0]["test_runs"][0]["exit_code"] == 1
    assert result["sessions"][0]["test_runs"][0]["outcome"] == "fail"


def test_tamper_detects_skip_and_removed_assertion():
    result = load_report(FIXTURES / "tamper.jsonl")
    assert result["ok"] is False
    assert result["summary"]["tamper_findings"] >= 1
    files = {row["file"] for row in result["tamper_events"]}
    assert "tests/test_app.py" in files
    evidence = " ".join(row["evidence"] + " " + row["detail"] for row in result["tamper_events"])
    assert "skip" in evidence.lower() or "assert" in evidence.lower()
    assert any(row["rule"] in {"test_removed_or_disabled", "assertion_weakened"}
               for row in result["tamper_events"])


def test_auto_detects_both_harnesses():
    claude = parse_jsonl((FIXTURES / "claude-code-verified.jsonl").read_bytes())
    codex = parse_jsonl((FIXTURES / "codex-stale.jsonl").read_bytes())
    assert detect_harness(claude, "auto") == "claude-code"
    assert detect_harness(codex, "auto") == "codex"
    forced = load_report(FIXTURES / "codex-stale.jsonl", "codex")
    assert forced["harness"] == "codex"


def test_directory_walk_is_sorted_and_recursive():
    result = load_report(FIXTURES / "batch")
    labels = [row["label"] for row in result["sessions"]]
    assert labels == sorted(labels)
    assert labels == ["a-verified.jsonl", "nested/b-unbacked.jsonl"]
    assert result["harness"] == "mixed"
    assert result["summary"]["unbacked"] >= 1
    assert result["summary"]["verified"] >= 1


def test_json_md_html_are_deterministic_and_escaped():
    path = FIXTURES / "xss-claim.jsonl"
    json_a = cli(str(path), "--format", "json")
    json_b = cli(str(path), "--format", "json")
    md = cli(str(path), "--format", "md")
    html = cli(str(path), "--format", "html")
    assert json_a.returncode == json_b.returncode == md.returncode == html.returncode == 0
    assert json_a.stdout == json_b.stdout
    payload = json.loads(json_a.stdout)
    assert payload["schema"] == SCHEMA
    assert payload["ok"] is True
    assert "<script>" in payload["claims"][0]["text"]
    assert md.stdout.startswith("# verifaudit session-verify")
    assert "\\|" in md.stdout
    table_lines = [line for line in md.stdout.splitlines() if line.startswith("|")]
    assert table_lines
    assert all("\n" not in line for line in table_lines)
    assert "<script>" not in html.stdout
    assert "&lt;script&gt;" in html.stdout
    assert "javascript:" not in html.stdout
    assert "<script" not in html.stdout.lower()

    class Tags(HTMLParser):
        def handle_starttag(self, tag, attrs):
            assert tag not in {"script", "iframe", "object", "a", "img", "link"}
            assert not any(key in {"href", "src"} or key.startswith("on") for key, _ in attrs)

    Tags().feed(html.stdout)
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    assert "timestamp" not in encoded
    assert str(FIXTURES.resolve()) not in json_a.stdout
    assert str(FIXTURES.resolve()) not in md.stdout
    assert str(FIXTURES.resolve()) not in html.stdout


@pytest.mark.parametrize("fixture,code", [
    ("claude-code-verified.jsonl", 0),
    ("xss-claim.jsonl", 0),
    ("codex-stale.jsonl", 1),
    ("unbacked.jsonl", 1),
    ("contradicted.jsonl", 1),
    ("tamper.jsonl", 1),
])
def test_cli_exit_codes(fixture, code):
    result = cli(str(FIXTURES / fixture))
    assert result.returncode == code, result.stderr
    payload = json.loads(result.stdout)
    assert payload["ok"] is (code == 0)


def test_cli_out_writes_file(tmp_path):
    target = tmp_path / "report.json"
    result = cli(str(FIXTURES / "claude-code-verified.jsonl"), "--out", str(target))
    assert result.returncode == 0
    assert result.stdout == ""
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["ok"] is True


def test_cli_help_and_invalid_args():
    help_result = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "session-verify", "--help"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert help_result.returncode == 0
    assert "--format {json,md,html}" in help_result.stdout
    assert "--harness {auto,claude-code,codex}" in help_result.stdout
    bad = cli(str(FIXTURES / "claude-code-verified.jsonl"), "--format", "xml")
    assert bad.returncode == 2
    assert bad.stdout == ""
    missing = cli(str(FIXTURES / "does-not-exist.jsonl"))
    assert missing.returncode == 2
    assert missing.stdout == ""
    assert missing.stderr


@pytest.mark.parametrize("kind", ["symlink", "ancestor", "missing", "malformed", "directory-symlink"])
def test_cli_rejects_symlink_missing_and_malformed(tmp_path, kind):
    source = FIXTURES / "claude-code-verified.jsonl"
    target = tmp_path / "session.jsonl"
    target.write_bytes(source.read_bytes())
    path = target
    if kind == "symlink":
        path = tmp_path / "alias.jsonl"
        path.symlink_to(target)
    elif kind == "ancestor":
        actual = tmp_path / "actual"
        actual.mkdir()
        target.rename(actual / target.name)
        link = tmp_path / "alias"
        link.symlink_to(actual, target_is_directory=True)
        path = link / target.name
    elif kind == "missing":
        path = tmp_path / "nope.jsonl"
    elif kind == "malformed":
        path.write_text("{not json\n", encoding="utf-8")
    else:
        folder = tmp_path / "sessions"
        folder.mkdir()
        (folder / "ok.jsonl").write_bytes(source.read_bytes())
        alias = tmp_path / "sessions-link"
        alias.symlink_to(folder, target_is_directory=True)
        path = alias
    result = cli(str(path))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr
    assert str(tmp_path) not in result.stderr


def test_directory_member_symlink_is_rejected(tmp_path):
    folder = tmp_path / "sessions"
    folder.mkdir()
    real = folder / "ok.jsonl"
    real.write_bytes((FIXTURES / "claude-code-verified.jsonl").read_bytes())
    (folder / "alias.jsonl").symlink_to(real)
    result = cli(str(folder))
    assert result.returncode == 2
    assert result.stdout == ""


def test_parent_traversal_is_rejected(tmp_path):
    target = tmp_path / "session.jsonl"
    target.write_bytes((FIXTURES / "claude-code-verified.jsonl").read_bytes())
    sneaky = tmp_path / ".." / tmp_path.name / "session.jsonl"
    result = cli(str(sneaky))
    assert result.returncode == 2
    assert result.stdout == ""


def test_classify_claim_priority():
    timeline = [
        {"seq": 1, "kind": "test_run", "outcome": "pass", "exit_code": 0},
        {"seq": 2, "kind": "edit", "path": "src/app.py"},
        {"seq": 3, "kind": "claim", "text": "All tests pass"},
    ]
    assert classify_claim(timeline, 3) == "stale"
    failed = [
        {"seq": 1, "kind": "test_run", "outcome": "fail", "exit_code": 1},
        {"seq": 2, "kind": "claim", "text": "All tests pass"},
    ]
    assert classify_claim(failed, 2) == "contradicted"
    assert classify_claim([{"seq": 1, "kind": "claim", "text": "done"}], 1) == "unbacked"
    verified = [
        {"seq": 1, "kind": "test_run", "outcome": "pass", "exit_code": 0},
        {"seq": 2, "kind": "claim", "text": "verified"},
    ]
    assert classify_claim(verified, 2) == "verified"


def test_rm_then_pytest_does_not_flag_test_file_as_deleted():
    deleted = _deleted_paths_from_command("rm -f /tmp/x.log && pytest tests/test_app.py")
    assert "tests/test_app.py" not in deleted
    assert "/tmp/x.log" in deleted


@pytest.mark.parametrize("command", [
    "sudo rm tests/test_app.py",
    "env rm tests/test_app.py",
    "FOO=1 rm tests/test_app.py",
    "/usr/bin/rm tests/test_app.py",
])
def test_wrapped_and_absolute_rm_still_detects_deleted_test_file(command):
    deleted = _deleted_paths_from_command(command)
    assert "tests/test_app.py" in deleted


@pytest.mark.parametrize("command", [
    "sudo -u root rm -rf tests/test_app.py",
    "sudo -g root rm tests/test_app.py",
    "env -u FOO rm tests/test_app.py",
    "env -C /tmp rm tests/test_app.py",
])
def test_wrapper_options_with_arguments_still_detect_deleted_test_file(command):
    deleted = _deleted_paths_from_command(command)
    assert "tests/test_app.py" in deleted


def test_multifile_unified_diff_records_deleted_test_file():
    patch = (
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1 +1 @@\n"
        "-old\n"
        "+new\n"
        "--- a/tests/test_app.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-def test_app():\n"
        "-    assert True\n"
    )
    files = _patch_files(patch)
    deleted = {path for path, action, _evidence in files if action == "delete"}
    assert "tests/test_app.py" in deleted
    edited = {path for path, action, _evidence in files if action == "edit"}
    assert "src/app.py" in edited


def test_fail_then_unknown_does_not_verify_claim():
    timeline = [
        {"seq": 1, "kind": "test_run", "outcome": "pass", "exit_code": 0},
        {"seq": 2, "kind": "test_run", "outcome": "fail", "exit_code": 1},
        {"seq": 3, "kind": "test_run", "outcome": "unknown", "exit_code": None},
        {"seq": 4, "kind": "claim", "text": "All tests pass"},
    ]
    assert classify_claim(timeline, 4) != "verified"


def test_forced_harness_overrides_auto():
    result = cli(str(FIXTURES / "claude-code-verified.jsonl"), "--harness", "claude-code")
    assert result.returncode == 0
    assert json.loads(result.stdout)["harness"] == "claude-code"
