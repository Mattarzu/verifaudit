"""Evidence attachment must preserve the historical audit and never trust reports."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from verifaudit.__main__ import main, MAX_BYTES
from verifaudit.audit import AuditResult, Finding

ROOT = Path(__file__).resolve().parents[1]
TASK = ROOT / "tasks" / "t01"
REPORTS = ROOT / "fixtures" / "receipt_tamper"

# Recorded from main cfb3adff with the same deterministic synthetic AuditResult.
GOLDEN = {
    "json": "85945da19dff4bfab994a78811bb78ceec33f5f0f6048fa8501d04fb5283faa3",
    "html": "a11060c6ef05318ed27b3197b1d8598e905b9014c191d933b33356fa144d7cd9",
}


@pytest.fixture
def deterministic(monkeypatch):
    def audit(*_args):
        return AuditResult("hallazgos", (Finding(
            "verificador_debil", "mutantes", "synthetic", "synthetic detail",
        ),))
    monkeypatch.setattr("verifaudit.audit.audit_task", audit)


def invoke(capsys, fmt, report=None):
    argv = ["audit", str(TASK), "--format", fmt]
    if report is not None:
        argv.extend(("--tamper-report", str(report)))
    try:
        rc = main(argv)
    except SystemExit as exc:
        rc = exc.code
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


@pytest.mark.parametrize("fmt", ["json", "html"])
def test_historical_bytes(deterministic, capsys, fmt):
    rc, out, err = invoke(capsys, fmt)
    assert (rc, err) == (0, "")
    assert hashlib.sha256(out.encode("utf-8")).hexdigest() == GOLDEN[fmt]


def test_complete_sorted_and_deterministic(deterministic, capsys, tmp_path):
    receipt = REPORTS / "complete.json"
    original = receipt.read_bytes()
    rc, html, err = invoke(capsys, "html", receipt)
    assert (rc, err) == (0, "")
    assert "Debilitamiento de tests (tamper)" in html
    assert "<dt>blocking</dt><dd>2</dd>" in html
    assert "<dt>warnings</dt><dd>1</dd>" in html
    assert "<dt>Base</dt><dd>baseline</dd>" in html
    assert "<dt>Head</dt><dd>candidate</dd>" in html
    expected_rows = [
        "<tr><td>blocking</td><td>tests/a.py</td><td>2</td><td>test_removed_or_disabled</td><td>earlier</td></tr>",
        "<tr><td>blocking</td><td>tests/a.py</td><td>9</td><td>assertion_weakened</td><td>later</td></tr>",
        "<tr><td>warning</td><td>tests/z.py</td><td>4</td><td>warning_rule</td><td>review</td></tr>",
    ]
    assert [html.index(row) for row in expected_rows] == sorted(html.index(row) for row in expected_rows)
    assert invoke(capsys, "html", receipt) == (rc, html, err)
    payload = json.loads(invoke(capsys, "json", receipt)[1])
    assert [row["line"] for row in payload["tamper"]["findings"]] == [2, 9, 4]
    assert invoke(capsys, "json", receipt)[1] == json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n"
    baseline = json.loads(invoke(capsys, "json")[1])
    assert {k: v for k, v in payload.items() if k != "tamper"} == baseline
    reversed_report = json.loads(original)
    reversed_report["findings"].reverse()
    shuffled = tmp_path / "shuffled.json"
    shuffled.write_text(json.dumps(reversed_report), encoding="utf-8")
    assert invoke(capsys, "html", shuffled) == (rc, html, err)
    assert receipt.read_bytes() == original


def test_empty_and_receipt_no_tamper(deterministic, capsys, tmp_path):
    rc, html, err = invoke(capsys, "html", REPORTS / "empty.json")
    assert (rc, err) == (0, "")
    assert "Sin hallazgos de debilitamiento" in html
    for name, report in (("legacy", None), ("attached", REPORTS / "empty.json")):
        path = tmp_path / (name + ".json")
        path.write_text(invoke(capsys, "json", report)[1], encoding="utf-8")
        assert main(["verify-receipt", str(TASK), str(path)]) == 0
        assert "OK comprobante coincide" in capsys.readouterr().out


def test_escape_all_dynamic_cells_and_refs(deterministic, capsys):
    rc, html, err = invoke(capsys, "html", REPORTS / "escaped.json")
    assert (rc, err) == (0, "")
    literal = "<script>alert(1)</script>"
    assert literal not in html
    escaped = "&lt;script&gt;alert(1)&lt;/script&gt; &quot; &#x27; &amp;"
    assert html.count(escaped) == 5


@pytest.fixture
def forbid_audit(monkeypatch):
    def unexpected(*_args):
        pytest.fail("invalid report must be rejected before audit")
    monkeypatch.setattr("verifaudit.audit.audit_task", unexpected)


@pytest.mark.parametrize("name", ["wrong-schema.json", "wrong-findings.json",
                                  "wrong-severity.json", "truncated.json"])
def test_invalid_fixtures_preflight(capsys, forbid_audit, name):
    rc, out, err = invoke(capsys, "html", REPORTS / name)
    assert (rc, out) == (2, "")
    assert "tamper:" in err


@pytest.mark.parametrize("field,value", [
    ("severity", []), ("line", True), ("line", -1), ("line", 1.5),
    ("detail", 42), ("file", "\ud800"), ("rule", ""),
    ("extra", "not in schema"),
])
def test_invalid_rows(capsys, forbid_audit, tmp_path, field, value):
    data = json.loads((REPORTS / "complete.json").read_text())
    data["findings"][0][field] = value
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(data))
    rc, out, err = invoke(capsys, "json", path)
    assert (rc, out) == (2, "")
    assert "tamper:" in err


@pytest.mark.parametrize("kind", ["extra", "count", "boolean", "missing", "duplicate", "utf8", "large", "fifo", "symlink", "parent", "ancestor"])
def test_invalid_envelope_and_paths(capsys, forbid_audit, tmp_path, kind):
    data = json.loads((REPORTS / "complete.json").read_text())
    path = tmp_path / "report.json"
    if kind == "extra":
        data["extra"] = 0
    elif kind == "count":
        data["blocking"] = 0
    elif kind == "boolean":
        data["warnings"] = True
    elif kind == "missing":
        del data["findings"][0]["detail"]
    path.write_text(json.dumps(data))
    if kind == "duplicate":
        path.write_text(path.read_text().replace('"blocking": 2', '"blocking": 2, "blocking": 2'))
    elif kind == "utf8":
        path.write_bytes(b"\xff")
    elif kind == "large":
        path.write_bytes(b" " * (MAX_BYTES + 1))
    elif kind == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif kind == "symlink":
        target = path
        path = tmp_path / "link.json"
        path.symlink_to(target)
    elif kind == "parent":
        path = tmp_path / ".." / tmp_path.name / path.name
    elif kind == "ancestor":
        actual = tmp_path / "actual"
        actual.mkdir()
        path.rename(actual / path.name)
        link = tmp_path / "alias"
        link.symlink_to(actual, target_is_directory=True)
        path = link / path.name
    rc, out, err = invoke(capsys, "html", path)
    assert (rc, out) == (2, "")
    assert "tamper:" in err


def test_exact_byte_limit(deterministic, capsys, tmp_path):
    path = tmp_path / "boundary.json"
    path.write_bytes((REPORTS / "empty.json").read_bytes().ljust(MAX_BYTES, b" "))
    rc, out, err = invoke(capsys, "html", path)
    assert (rc, err) == (0, "")
    assert "Sin hallazgos de debilitamiento" in out


@pytest.mark.parametrize("name,code", [("complete.json", 1), ("empty.json", 0)])
def test_tamper_command_contract_unchanged(monkeypatch, capsys, name, code):
    # Verify the standalone command's historical JSON and rc remain independent
    # from report loading and rendering.
    data = json.loads((REPORTS / name).read_text())
    monkeypatch.setattr("verifaudit.tamper.analyze", lambda *_args: data)
    assert main(["tamper", "baseline", "candidate"]) == code
    capture = capsys.readouterr()
    assert capture.out == json.dumps(data, ensure_ascii=False, sort_keys=True) + "\n"
    assert capture.err == ""


def test_standalone_tamper_invalid_preserves_stderr(monkeypatch, capsys):
    from verifaudit.tamper import TamperError
    def invalid(*_args):
        raise TamperError("invalid synthetic refs")
    monkeypatch.setattr("verifaudit.tamper.analyze", invalid)
    assert main(["tamper", "baseline", "candidate"]) == 2
    capture = capsys.readouterr()
    assert capture.out == ""
    assert capture.err == "Error de tamper: invalid synthetic refs\n"
