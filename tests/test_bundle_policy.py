"""Offline declarative evidence-bundle policy evaluation."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "bundle_policy"
AS_OF = "2026-12-25T00:00:00Z"
SECRET = "synth-secret-token-DO-NOT-ECHO-9f3a"
PASSWORD = "synth-password-DO-NOT-ECHO"
SCHEMA = "verifaudit-bundle-policy-eval/v1"


def cli(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit.bundle_policy", *args],
        cwd=cwd, capture_output=True, text=True, check=False, timeout=15,
    )


def evaluate(bundle: Path, policy: Path = FIXTURES / "policy.json",
             as_of: str = AS_OF, fmt: str = "json") -> subprocess.CompletedProcess[str]:
    return cli(str(bundle), "--policy", str(policy), "--as-of", as_of, "--format", fmt)


def report_of(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.stderr == ""
    return json.loads(result.stdout)


def snapshot(root: Path) -> dict[str, tuple[int, str]]:
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and not path.is_symlink():
            files[str(path.relative_to(root))] = (
                path.stat().st_mtime_ns,
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
    return files


def test_evaluate_bundle_does_not_open_sockets(monkeypatch):
    def blocked(*_args, **_kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    from verifaudit.bundle_policy import evaluate_bundle

    report = evaluate_bundle(FIXTURES / "compliant", FIXTURES / "policy.json", AS_OF)
    assert report["ok"] is True


def test_compliant_directory_bundle_passes():
    result = evaluate(FIXTURES / "compliant")
    assert result.returncode == 0
    report = report_of(result)
    assert report["schema"] == SCHEMA
    assert report["ok"] is True
    assert report["as_of"] == AS_OF
    assert report["policy_id"] == "synthetic-ci-gate"
    assert report["summary"]["errors"] == 0
    assert report["findings"] == []


def test_compliant_inline_json_bundle_passes():
    result = evaluate(FIXTURES / "compliant-inline.json")
    assert result.returncode == 0
    assert report_of(result)["ok"] is True


def test_toml_policy_matches_json_policy():
    json_result = evaluate(FIXTURES / "compliant", FIXTURES / "policy.json")
    toml_result = evaluate(FIXTURES / "compliant", FIXTURES / "policy.toml")
    assert json_result.returncode == toml_result.returncode == 0
    assert json_result.stdout == toml_result.stdout


def test_missing_required_field_fails():
    result = evaluate(FIXTURES / "missing-field")
    assert result.returncode == 1
    report = report_of(result)
    assert report["ok"] is False
    codes = {(row["code"], row["artifact"], row["field"]) for row in report["findings"]}
    assert ("missing_field", "audit", "status") in codes
    assert all(row["severity"] == "error" for row in report["findings"] if row["code"] == "missing_field")


def test_stale_evidence_fails_against_as_of():
    result = evaluate(FIXTURES / "stale")
    assert result.returncode == 1
    report = report_of(result)
    assert any(row["code"] == "stale_evidence" and row["severity"] == "error"
               for row in report["findings"])


def test_as_of_is_deterministic_and_ignores_wall_clock(monkeypatch):
    first = evaluate(FIXTURES / "compliant")
    second = evaluate(FIXTURES / "compliant")
    assert first.stdout == second.stdout
    stale_fresh = evaluate(FIXTURES / "stale", as_of="2026-12-02T00:00:00Z")
    assert stale_fresh.returncode == 0
    assert report_of(stale_fresh)["ok"] is True


def test_invalid_digest_fails():
    result = evaluate(FIXTURES / "invalid-digest")
    assert result.returncode == 1
    report = report_of(result)
    assert any(row["code"] == "invalid_digest" and row["artifact"] == "audit"
               for row in report["findings"])


def test_digest_mismatch_fails(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "artifacts").mkdir()
    for name in ("audit.json", "session.json"):
        (bundle / "artifacts" / name).write_bytes(
            (FIXTURES / "compliant" / "artifacts" / name).read_bytes()
        )
    payload = json.loads((FIXTURES / "compliant" / "bundle.json").read_text(encoding="utf-8"))
    payload["artifacts"][0]["sha256"] = "0" * 64
    (bundle / "bundle.json").write_text(json.dumps(payload), encoding="utf-8")
    result = evaluate(bundle)
    assert result.returncode == 1
    assert any(row["code"] == "digest_mismatch" for row in report_of(result)["findings"])


def test_warn_only_extra_artifact_passes():
    result = evaluate(FIXTURES / "warn-only")
    assert result.returncode == 0
    report = report_of(result)
    assert report["ok"] is True
    assert report["summary"]["errors"] == 0
    assert report["summary"]["warnings"] >= 1
    assert any(row["code"] == "extra_artifact" and row["severity"] == "warn"
               for row in report["findings"])


def test_warn_only_stale_passes_with_warn_policy():
    result = evaluate(FIXTURES / "stale", FIXTURES / "policy-warn-stale.json")
    assert result.returncode == 0
    report = report_of(result)
    assert report["ok"] is True
    assert any(row["code"] == "stale_evidence" and row["severity"] == "warn"
               for row in report["findings"])


def test_error_severity_stale_fails_with_default_policy():
    result = evaluate(FIXTURES / "stale", FIXTURES / "policy.json")
    assert result.returncode == 1
    assert report_of(result)["ok"] is False


@pytest.mark.parametrize("kind", ["bundle-symlink", "artifact-symlink", "dir-symlink", "policy-symlink"])
def test_symlink_rejected(tmp_path, kind):
    bundle = tmp_path / "compliant"
    policy = tmp_path / "policy.json"
    policy.write_bytes((FIXTURES / "policy.json").read_bytes())
    (bundle / "artifacts").mkdir(parents=True)
    (bundle / "bundle.json").write_bytes((FIXTURES / "compliant" / "bundle.json").read_bytes())
    for name in ("audit.json", "session.json"):
        (bundle / "artifacts" / name).write_bytes(
            (FIXTURES / "compliant" / "artifacts" / name).read_bytes()
        )
    target = bundle
    if kind == "bundle-symlink":
        link = tmp_path / "bundle-link.json"
        real = bundle / "bundle.json"
        data = real.read_bytes()
        real.unlink()
        outside = tmp_path / "outside-bundle.json"
        outside.write_bytes(data)
        real.symlink_to(outside)
    elif kind == "artifact-symlink":
        artifact = bundle / "artifacts" / "audit.json"
        data = artifact.read_bytes()
        artifact.unlink()
        outside = tmp_path / "outside-audit.json"
        outside.write_bytes(data)
        artifact.symlink_to(outside)
    elif kind == "dir-symlink":
        link = tmp_path / "dir-link"
        link.symlink_to(bundle, target_is_directory=True)
        target = link
    else:
        link = tmp_path / "policy-link.json"
        link.symlink_to(policy)
        policy = link
    result = evaluate(target, policy)
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr
    assert str(tmp_path) not in result.stderr
    assert SECRET not in result.stderr


def test_oversized_input_rejected(tmp_path):
    bundle = tmp_path / "huge.json"
    bundle.write_bytes(b"{" + b" " * 1_048_576 + b"}")
    result = evaluate(bundle)
    assert result.returncode == 2
    assert result.stdout == ""


def test_secret_redaction_in_reports_and_errors(tmp_path):
    result = evaluate(FIXTURES / "secrets")
    combined = result.stdout + result.stderr
    assert SECRET not in combined
    assert PASSWORD not in combined
    assert str(FIXTURES / "secrets") not in combined
    broken = tmp_path / "broken.json"
    broken.write_text('{"api_token": "%s", "schema":' % SECRET, encoding="utf-8")
    failed = evaluate(broken)
    assert failed.returncode == 2
    leaked = failed.stdout + failed.stderr
    assert SECRET not in leaked
    assert str(tmp_path) not in leaked


def test_markdown_report_is_deterministic_and_escaped():
    first = evaluate(FIXTURES / "warn-only", fmt="markdown")
    second = evaluate(FIXTURES / "warn-only", fmt="markdown")
    assert first.returncode == second.returncode == 0
    assert first.stdout == second.stdout
    assert first.stdout.startswith("# ")
    assert "extra\\_artifact" in first.stdout or "extra_artifact" in first.stdout
    json_report = evaluate(FIXTURES / "warn-only", fmt="json")
    assert json.loads(json_report.stdout)["summary"]["warnings"] >= 1


def test_input_files_are_not_modified():
    before = snapshot(FIXTURES / "compliant")
    policy_before = hashlib.sha256((FIXTURES / "policy.json").read_bytes()).hexdigest()
    result = evaluate(FIXTURES / "compliant")
    assert result.returncode == 0
    assert snapshot(FIXTURES / "compliant") == before
    assert hashlib.sha256((FIXTURES / "policy.json").read_bytes()).hexdigest() == policy_before


def test_missing_as_of_and_unknown_format_are_invalid():
    missing = cli(str(FIXTURES / "compliant"), "--policy", str(FIXTURES / "policy.json"))
    assert missing.returncode == 2
    bad = evaluate(FIXTURES / "compliant", fmt="xml")
    assert bad.returncode == 2


def test_library_evaluate_bundle_matches_cli():
    from verifaudit.bundle_policy import evaluate_bundle, render_report

    report = evaluate_bundle(FIXTURES / "compliant", FIXTURES / "policy.json", AS_OF)
    cli_report = report_of(evaluate(FIXTURES / "compliant"))
    assert report == cli_report
    rendered = render_report(report, "json")
    assert rendered == evaluate(FIXTURES / "compliant").stdout


def test_backward_compatible_legacy_cli_help_and_check():
    help_result = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "--help"],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=15,
    )
    assert help_result.returncode == 0
    assert "bundle-policy" not in help_result.stdout
    assert "receipt-bundle" in help_result.stdout or "check" in help_result.stdout
    check = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "check", "tasks/t01"],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=15,
    )
    assert check.returncode == 0
    evidence = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit.evidence_bundle", "--help"],
        cwd=ROOT, capture_output=True, text=True, check=False, timeout=15,
    )
    assert evidence.returncode == 0


def test_help_lists_required_flags():
    result = cli("--help")
    assert result.returncode == 0
    assert "--policy" in result.stdout
    assert "--as-of" in result.stdout
    assert "--format" in result.stdout
    assert "markdown" in result.stdout


def test_parent_traversal_rejected(tmp_path):
    result = evaluate(FIXTURES / "compliant" / ".." / "compliant")
    assert result.returncode == 2


def test_fifo_rejected(tmp_path):
    bundle = tmp_path / "fifo.json"
    os.mkfifo(bundle)
    result = evaluate(bundle)
    assert result.returncode == 2
    assert result.stdout == ""
