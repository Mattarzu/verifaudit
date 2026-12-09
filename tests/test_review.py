import shutil
from pathlib import Path

import pytest

from verifaudit import runner
from verifaudit.__main__ import FormatError, check, main
from verifaudit.audit import audit_task
from verifaudit.report import build_report, render_markdown

TASK = Path(__file__).resolve().parents[1] / "tasks" / "t12_labels_review"


def results(status, *, declared=True):
    return [
        runner.CandidateResult("referencia", "referencia", "pass", "tests_passed"),
        runner.CandidateResult("mutantes", "equivalent_loop", status, "", declared),
        runner.CandidateResult("mutantes", "omits_last", "fail", "test_assertion"),
        runner.CandidateResult("alternativas", "a", "pass", "tests_passed"),
        runner.CandidateResult("alternativas", "b", "pass", "tests_passed"),
    ]


@pytest.mark.parametrize("status", ["pass", "fail"])
def test_declared_evaluable_does_not_reduce_score(monkeypatch, status):
    monkeypatch.setattr(runner, "run_task", lambda *a, **k: results(status))
    report = build_report(TASK)
    finding, = report["tasks"][0]["findings"]
    assert finding["cause"] == "revisar"
    assert ("pero falló" in finding["detail"]) == (status == "fail")
    assert report["tasks"][0]["status"] == "sana"
    assert report["summary"]["score"] == 100
    assert "revisar" in render_markdown(report)
    declared, = [c for c in report["tasks"][0]["candidates"] if c.get("declared_equivalent")]
    assert declared["name"] == "equivalent_loop"


def test_undeclared_survivor_still_counts(monkeypatch):
    monkeypatch.setattr(runner, "run_task", lambda *a, **k: results("pass", declared=False))
    report = build_report(TASK)
    assert report["summary"]["score"] == 0
    assert report["tasks"][0]["findings"][0]["cause"] == "verificador_debil"
    assert all("declared_equivalent" not in c for c in report["tasks"][0]["candidates"])


def test_unknown_declared_mutant_stays_unknown(monkeypatch):
    monkeypatch.setattr(runner, "run_task", lambda *a, **k: results("no_evaluable"))
    result = audit_task(TASK)
    assert result.status == "no_evaluable"
    assert result.findings[0].cause == "no_evaluable"


@pytest.mark.parametrize("mutantes", [
    '["does_not_exist"]', '["equivalent_loop", "equivalent_loop"]',
    '["../equivalent_loop"]', '[true]', '"equivalent_loop"',
])
def test_bad_review_names_fail_check(tmp_path, mutantes, capsys):
    path = tmp_path / "task"
    shutil.copytree(TASK, path)
    manifest = path / "tarea.toml"
    manifest.write_text(manifest.read_text().replace('["equivalent_loop"]', mutantes))
    with pytest.raises(FormatError):
        check(path)
    with pytest.raises(SystemExit, match="2"):
        main(["check", str(path)])
    assert "revisar.mutantes" in capsys.readouterr().err


def test_runner_carries_declaration_even_if_preflight_unavailable(monkeypatch):
    monkeypatch.setattr(runner, "_preflight", lambda _: False)
    out = runner.run_task(TASK)
    assert {c.name for c in out if c.declared_equivalent} == {"equivalent_loop"}
    assert {c.status for c in out} == {"no_evaluable"}


def test_check_manifest_invalid_utf8_returns_explained_rc2(tmp_path):
    import shutil
    import subprocess
    import sys

    repo = Path(__file__).resolve().parents[1]
    task = tmp_path / "utf8-task"
    shutil.copytree(repo / "tasks" / "t01", task)
    (task / "tarea.toml").write_bytes(bytes([255, 254]))
    result = subprocess.run(
        [sys.executable, "-m", "verifaudit", "check", str(task)],
        cwd=repo, text=True, capture_output=True, check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""
    assert result.stderr == "Error de formato: tarea.toml no está en UTF-8\n"
