"""Offline receipt-diff: regressions, formats, escaping, CLI exits."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.__main__ import MAX_BYTES, main
from verifaudit.receipt_diff import DIFF_SCHEMA, compare_receipts

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "receipt_diff"
VERIFY = ROOT / "fixtures" / "receipt_verify"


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


def test_identical_receipts_have_no_regression():
    result = compare_receipts(FIXTURES / "baseline.json", FIXTURES / "baseline.json")
    assert result["schema"] == DIFF_SCHEMA
    assert result["regression"] is False
    assert result["regressions"] == []
    encoded = json.dumps(result, ensure_ascii=False, sort_keys=True)
    assert str(ROOT) not in encoded


def test_regression_detects_failed_check_tamper_and_artifact_change():
    result = compare_receipts(FIXTURES / "baseline.json", FIXTURES / "regression.json")
    assert result["regression"] is True
    codes = {row["code"] for row in result["regressions"]}
    assert "candidate_regressed" in codes
    assert "finding_added" in codes
    assert "tamper_finding_added" in codes
    assert "artifact_changed" in codes
    assert result["regressions"] == sorted(
        result["regressions"],
        key=lambda row: (row["code"], row.get("id", ""), row.get("detail", "")),
    )


def test_improvement_is_not_a_regression():
    result = compare_receipts(
        FIXTURES / "improvement-before.json", FIXTURES / "improvement-after.json",
    )
    assert result["regression"] is False
    assert result["improvements"]
    codes = {row["code"] for row in result["improvements"]}
    assert "candidate_improved" in codes or "finding_removed" in codes


def test_dropped_tamper_and_severity_escalation_are_regressions():
    dropped = compare_receipts(
        FIXTURES / "tamper-before.json", FIXTURES / "tamper-after-dropped.json",
    )
    assert dropped["regression"] is True
    assert any(row["code"] == "tamper_verification_dropped" for row in dropped["regressions"])
    escalated = compare_receipts(
        FIXTURES / "severity-before.json", FIXTURES / "severity-after.json",
    )
    assert escalated["regression"] is True
    assert any(row["code"] == "tamper_severity_escalated" for row in escalated["regressions"])


def test_cli_positional_and_flags_match(capsys):
    positional = invoke(
        capsys, "receipt-diff",
        str(FIXTURES / "baseline.json"), str(FIXTURES / "regression.json"),
    )
    flagged = invoke(
        capsys, "receipt-diff",
        "--before", str(FIXTURES / "baseline.json"),
        "--after", str(FIXTURES / "regression.json"),
    )
    assert positional[0] == 0
    assert positional[2] == ""
    assert flagged[1] == positional[1]
    payload = json.loads(positional[1])
    assert payload["regression"] is True
    failed = invoke(
        capsys, "receipt-diff", "--fail-on-regression",
        str(FIXTURES / "baseline.json"), str(FIXTURES / "regression.json"),
    )
    assert failed[0] == 1
    clean = invoke(
        capsys, "receipt-diff", "--fail-on-regression",
        str(FIXTURES / "baseline.json"), str(FIXTURES / "baseline.json"),
    )
    assert clean[0] == 0
    improved = invoke(
        capsys, "receipt-diff", "--fail-on-regression",
        str(FIXTURES / "improvement-before.json"), str(FIXTURES / "improvement-after.json"),
    )
    assert improved[0] == 0


def test_cli_formats_are_deterministic_and_escaped(capsys):
    args = [
        "receipt-diff",
        str(FIXTURES / "xss-before.json"), str(FIXTURES / "xss-after.json"),
    ]
    json_out = invoke(capsys, *args, "--format", "json")
    md_out = invoke(capsys, *args, "--format", "md")
    html_out = invoke(capsys, *args, "--format", "html")
    assert json_out[0] == md_out[0] == html_out[0] == 0
    assert invoke(capsys, *args, "--format", "json") == json_out
    assert invoke(capsys, *args, "--format", "md") == md_out
    assert invoke(capsys, *args, "--format", "html") == html_out
    md = md_out[1]
    html = html_out[1]
    assert "\\|" in md
    assert "|\nnewline" not in md
    assert "<script>" not in html.lower()
    assert "javascript:" not in html.lower()
    assert "http://" not in html.lower()
    assert "https://" not in html.lower()
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<!doctype html>" in html.lower()
    assert str(FIXTURES.resolve()) not in json_out[1]
    assert str(FIXTURES.resolve()) not in md
    assert str(FIXTURES.resolve()) not in html


@pytest.mark.parametrize("kind", ["symlink", "large", "json", "digest"])
def test_cli_invalid_inputs_exit_2(tmp_path, kind):
    baseline = tmp_path / "before.json"
    current = tmp_path / "after.json"
    baseline.write_bytes((FIXTURES / "baseline.json").read_bytes())
    current.write_bytes((FIXTURES / "baseline.json").read_bytes())
    if kind == "symlink":
        link = tmp_path / "alias.json"
        link.symlink_to(current)
        current = link
    elif kind == "large":
        current.write_bytes(b" " * (MAX_BYTES + 1))
    elif kind == "json":
        current.write_text("{", encoding="utf-8")
    elif kind == "digest":
        current.write_bytes((VERIFY / "tampered-digest.json").read_bytes())
    result = cli("receipt-diff", "--fail-on-regression", str(baseline), str(current))
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr


def test_missing_pair_and_mixed_flags_exit_2():
    missing = cli("receipt-diff", str(FIXTURES / "baseline.json"))
    assert missing.returncode == 2
    mixed = cli(
        "receipt-diff",
        str(FIXTURES / "baseline.json"), str(FIXTURES / "baseline.json"),
        "--before", str(FIXTURES / "baseline.json"),
    )
    assert mixed.returncode == 2


def test_diff_compares_the_exact_receipts_it_verified(monkeypatch):
    from verifaudit import receipt_verify

    paths = [FIXTURES / "baseline.json", FIXTURES / "regression.json"]
    reads = []
    read = receipt_verify.load_json

    def record(path):
        reads.append(path)
        return read(path)

    monkeypatch.setattr(receipt_verify, "load_json", record)
    assert compare_receipts(*paths)["regression"]
    assert reads == paths
