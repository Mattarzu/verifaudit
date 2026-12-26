"""HTML evidence, receipt integrity and CLI invariants."""
import json
from html.parser import HTMLParser
from pathlib import Path

import pytest

from verifaudit.__main__ import main
from verifaudit.receipt_verify import (
    _contradictory_trials, canonical_receipt_digest, render_verify, verify_receipts,
)

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "receipt_verify"


def invoke(capsys, *paths):
    try:
        code = main(["receipt-verify", "--format", "html", *map(str, paths)])
    except SystemExit as error:
        code = error.code
    output = capsys.readouterr()
    return code, output.out, output.err


def clean():
    return json.loads((FIXTURES / "clean.json").read_text())


def save(path, payload):
    payload["receipt_sha256"] = canonical_receipt_digest(payload)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.mark.parametrize(("status", "trials", "conflict"), [
    ("pass", ["pass", "fail"], True),
    ("fail", ["pass"], True),
    ("pass", ["no_evaluable"], True),
    ("inestable", ["pass", "fail", "no_evaluable"], True),
    ("inestable", ["pass", "pass"], True),
    ("inestable", ["pass", "fail"], False),
    ("pass", ["pass", "pass"], False),
    ("fail", ["fail"], False),
    ("no_evaluable", ["pass", "pass"], False),
    ("no_evaluable", ["no_evaluable", "pass"], False),
])
def test_trials_follow_runner_semantics(status, trials, conflict):
    assert _contradictory_trials({"status": status, "trials": trials}) is conflict


def test_valid_digest_does_not_hide_inconsistent_trials(tmp_path, capsys):
    payload = clean()
    payload["candidates"][0]["trials"] = ["fail", "pass"]
    receipt = save(tmp_path / "contradiction.json", payload)
    result = verify_receipts([receipt])
    assert not result["ok"]
    row = result["receipts"][0]
    assert row["status"] == "integrity_failure"
    assert row["integrity_errors"] == ["trials_mismatch"]
    assert row["receipt_sha256"] == row["receipt_sha256_declared"]
    code, html, err = invoke(capsys, receipt)
    assert (code, err) == (1, "")
    assert "corridas que contradicen" in html and "Coincide" in html


def test_missing_evidence_is_not_a_successful_check(tmp_path, capsys):
    payload = clean()
    del payload["candidates"][0]["trials"]
    partial = save(tmp_path / "partial.json", payload)
    del payload["candidates"]
    legacy = save(tmp_path / "legacy.json", payload)
    files = [partial, legacy, FIXTURES / "clean-legacy.json"]
    code, html, err = invoke(capsys, *files)
    assert (code, err) == (0, "")
    for text in ("3 de 4 candidatos con detalle", "Sin candidatos", "Sin declarar",
                 "Sin informe adjunto", "sin contrastar", "sin autenticar"):
        assert text in html
    result = verify_receipts(files)
    assert all("evidence" not in row for row in result["receipts"])
    assert "Sin datos de cobertura" in render_verify(result, "html")


def test_deterministic_mixed_files_and_independent_findings(capsys):
    paths = [FIXTURES / filename for filename in (
        "clean.json", "blocking-tamper.json", "tampered-digest.json", "clean.json",
    )]
    code, html, err = invoke(capsys, *paths)
    assert (code, err) == (1, "")
    assert invoke(capsys, *paths) == (code, html, err)
    assert html.count("<article ") == 4
    assert html.count("<details>") == 4
    assert "Bloqueos 1" in html and "No coincide" in html
    assert "Auditoría declarada" in html
    assert str(FIXTURES) not in html


class Guard(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.labels = set(), set()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        assert tag not in {"script", "iframe", "base", "link", "img", "object", "embed", "form", "a"}
        for key, value in attrs:
            assert not key.startswith("on") and key not in {"src", "href", "action", "srcdoc"}
            if key == "id":
                assert value not in self.ids
                self.ids.add(value)
            if key == "aria-labelledby":
                self.labels.add(value)


def test_no_active_content_or_private_details(tmp_path, capsys):
    name = 'a<img src=x onerror="alert(1)">\u202e.json'
    payload = clean()
    del payload["candidates"]
    payload["status"] = "hallazgos"
    payload["findings"] = [{
        "cause": "verificador_debil", "category": "mutantes",
        "name": "<script>bad()</script>", "detail": "PRIVATE-CANARY",
    }]
    receipt = save(tmp_path / name, payload)
    code, html, err = invoke(capsys, receipt, receipt)
    assert (code, err) == (0, "")
    assert "&lt;img" in html and "PRIVATE-CANARY" not in html
    assert "\u202e" not in html and "\\u202e" in html
    assert 'lang="es-AR"' in html and "default-src 'none'" in html
    assert "verificador_debil (1)" in html
    assert "Revisá la auditoría" in html and "Sin bloqueos" in html
    guard = Guard()
    guard.feed(html)
    assert guard.tags.count("h1") == guard.tags.count("main") == 1
    assert guard.tags.count("summary") == guard.tags.count("article") == 2
    assert len(guard.labels) == 3 and guard.labels <= guard.ids


def test_rejected_input_never_emits_partial_html(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    code, out, err = invoke(capsys, FIXTURES / "clean.json", bad)
    assert code == 2 and out == "" and err


@pytest.mark.parametrize("lengths", [(2, 3, 3, 3), (6, 6, 6, 6)])
@pytest.mark.parametrize("fmt", ["json", "md", "html"])
def test_impossible_trial_counts_block_even_with_a_matching_digest(lengths, fmt, tmp_path, capsys):
    payload = clean()
    for row, count in zip(payload["candidates"], lengths, strict=True):
        row["trials"] = [row["status"]] * count
    receipt = save(tmp_path / "wrong-count.json", payload)
    code = main(["receipt-verify", str(receipt), "--format", fmt])
    out, err = capsys.readouterr()
    assert (code, err) == (1, "")
    if fmt == "json":
        row = json.loads(out)["receipts"][0]
        assert row["integrity_errors"] == ["trials_mismatch"]
        assert row["receipt_sha256_declared"] == row["receipt_sha256"]
    elif fmt == "md":
        assert "integrity_failure" in out
    else:
        assert "Bloqueado" in out and "cantidad de repeticiones" in out and "Coincide" in out


@pytest.mark.parametrize("count", range(1, 6))
def test_valid_trial_counts_keep_legacy_rows_optional(count, tmp_path):
    payload = clean()
    for row in payload["candidates"]:
        row["trials"] = [row["status"]] * count
    del payload["candidates"][0]["trials"]
    receipt = save(tmp_path / "partial.json", payload)
    result = verify_receipts([receipt], include_evidence=True)
    assert result["ok"]
    assert "3 de 4 candidatos con detalle" in render_verify(result, "html")


def test_bad_counts_propagate_to_bundle_and_diff(tmp_path, capsys):
    payload = clean()
    payload["candidates"][0]["trials"].pop()
    path = save(tmp_path / "incomplete.json", payload)
    assert main(["receipt-bundle", str(tmp_path)]) == 1
    assert json.loads(capsys.readouterr().out)["receipts"][0]["integrity_errors"] == ["trials_mismatch"]
    with pytest.raises(SystemExit) as exc:
        main(["receipt-diff", str(FIXTURES / "clean.json"), str(path)])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert not out and "integridad" in err


def test_unavailable_audit_keeps_its_exit_and_has_a_consistent_html_receipt(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr("verifaudit.runner._preflight", lambda _: False)
    task = FIXTURES.parents[1] / "tasks" / "t01"
    assert main(["audit", str(task), "--repeticiones", "3"]) == 3
    out, err = capsys.readouterr()
    assert json.loads(out)["status"] == "no_evaluable" and "no_evaluable" in err
    path = tmp_path / "audit.json"
    path.write_text(out, encoding="utf-8")

    code, html, err = invoke(capsys, path)
    assert (code, err) == (0, "")
    assert "Auditoría declarada · <strong>no_evaluable</strong>" in html
    assert "4 de 4 candidatos con detalle" in html and "Revisá la auditoría" in html
