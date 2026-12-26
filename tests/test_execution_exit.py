"""Exit status is about evidence availability, independently of report format."""
import json
from dataclasses import replace
from pathlib import Path

import pytest

from verifaudit import runner
from verifaudit.__main__ import main
from verifaudit.receipt import verify_receipt

TASK = Path(__file__).resolve().parents[1] / "tasks" / "t01"


def candidates():
    return [
        runner.CandidateResult("referencia", "referencia", "pass", "tests_passed"),
        runner.CandidateResult("mutantes", "absoluto", "fail", "test_assertion"),
        runner.CandidateResult("alternativas", "condicional", "pass", "tests_passed"),
        runner.CandidateResult("alternativas", "saturacion", "pass", "tests_passed"),
    ]


@pytest.mark.parametrize("repetitions", ["1", "3"])
@pytest.mark.parametrize("mode", ["run", "json", "html", "out"])
def test_unavailable_sandbox_returns_3_after_emitting_evidence(mode, repetitions, monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(runner, "_preflight", lambda _: False)
    report = tmp_path / "report.json"
    args = ["run" if mode in ("run", "out") else "audit", str(TASK), "--repeticiones", repetitions]
    if mode == "out":
        args += ["--out", str(report)]
    elif mode in ("json", "html"):
        args += ["--format", mode]

    assert main(args) == 3
    stdout, stderr = capsys.readouterr()
    assert "no_evaluable" in stderr
    if mode == "run":
        rows = [json.loads(line) for line in stdout.splitlines()]
        assert len(rows) == 4
        assert all(row["status"] == "no_evaluable" and row["reason"] == "sandbox_unavailable"
                   for row in rows)
    elif mode == "out":
        assert not stdout
        assert json.loads(report.read_bytes())["summary"]["counts"]["no_evaluable"] == 1
        assert "N/A" in report.with_suffix(".md").read_text()
    elif mode == "html":
        assert ">no_evaluable</p>" in stdout
    else:
        assert json.loads(stdout)["status"] == "no_evaluable"
        report.write_text(stdout)
        assert verify_receipt(TASK, report)


@pytest.mark.parametrize("mode", ["run", "audit", "out"])
@pytest.mark.parametrize("problem", ["timeout", "unstable", "missing", "equivalent", "mixed"])
def test_incomplete_evidence_is_not_hidden_by_other_results(mode, problem, monkeypatch, tmp_path, capsys):
    trials = [candidates() for _ in range(3)]
    if problem == "mixed":
        for rows in trials:
            rows[0] = replace(rows[0], status="fail", reason="test_assertion")
    if problem in ("timeout", "mixed"):
        trials[1][-1] = replace(trials[1][-1], status="no_evaluable", reason="timeout")
    elif problem == "unstable":
        trials[1][-1] = replace(trials[1][-1], status="fail", reason="test_assertion")
    elif problem == "missing":
        trials[1].pop()
    else:
        for rows in trials:
            rows[1] = replace(rows[1], declared_equivalent=True)
    source = iter(trials)
    monkeypatch.setattr(runner, "run_task", lambda *a, **kw: next(source))
    dest = tmp_path / "batch.json"
    args = ["run", str(TASK), "--out", str(dest)] if mode == "out" else [mode, str(TASK)]
    assert main(args) == 3
    stdout, stderr = capsys.readouterr()
    assert "no_evaluable" in stderr
    if mode == "run":
        rows = [json.loads(line) for line in stdout.splitlines()]
        assert len(rows) == 4
        if problem == "unstable":
            assert rows[-1]["status"] == "inestable"
        if problem in ("timeout", "mixed", "missing"):
            assert rows[-1]["trials"] == ["pass", "no_evaluable", "pass"]
    else:
        row = json.loads(dest.read_bytes())["tasks"][0] if mode == "out" else json.loads(stdout)
        assert row["status"] == ("tarea_invalida" if problem == "mixed" else "no_evaluable")


@pytest.mark.parametrize("mutant", ["pass", "fail"])
def test_completed_run_keeps_its_exit_even_with_findings(mutant, capsys, monkeypatch):
    rows = candidates()
    if mutant == "pass":
        rows[1] = replace(rows[1], status="pass", reason="tests_passed")
    monkeypatch.setattr(runner, "run_task", lambda *a, **kw: rows)
    assert main(["run", str(TASK)]) == 0
    assert not capsys.readouterr().err
    assert main(["audit", str(TASK)]) == 0
    stdout, stderr = capsys.readouterr()
    assert not stderr
    assert json.loads(stdout)["status"] == ("hallazgos" if mutant == "pass" else "sana")


def test_empty_collection_still_writes_both_reports(tmp_path, capsys):
    tasks = tmp_path / "empty"
    tasks.mkdir()
    dest = tmp_path / "empty.json"
    assert main(["run", str(tasks), "--out", str(dest)]) == 3
    assert "no_evaluable" in capsys.readouterr().err
    assert json.loads(dest.read_bytes())["tasks"] == []
    assert dest.with_suffix(".md").is_file()


def test_write_error_takes_precedence_over_incomplete_evidence(monkeypatch, tmp_path, capsys):
    def failed_write(*args):
        raise OSError("private path")

    monkeypatch.setattr(runner, "_preflight", lambda _: False)
    monkeypatch.setattr("verifaudit.report.save_reports", failed_write)
    with pytest.raises(SystemExit) as exc:
        main(["run", str(TASK), "--out", str(tmp_path / "results.json")])
    assert exc.value.code == 2
    stdout, stderr = capsys.readouterr()
    assert not stdout and "Error de informe" in stderr and "private path" not in stderr
