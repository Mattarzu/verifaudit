"""Report formatting, aggregation and CLI compatibility."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.__main__ import main
from verifaudit.report import build_report
from verifaudit.runner import CandidateResult

ROOT = Path(__file__).resolve().parents[1]
GOLDEN = ROOT / "tests" / "golden" / "report"


def outcomes(kind):
    return [
        CandidateResult("referencia", "referencia", "pass", "tests_passed"),
        CandidateResult("mutantes", "otro", "pass" if kind == "debil" else "fail",
                        "tests_passed" if kind == "debil" else "test_assertion"),
        CandidateResult("alternativas", "a", "no_evaluable" if kind == "pendiente" else "pass",
                        "sandbox_unavailable" if kind == "pendiente" else "tests_passed"),
        CandidateResult("alternativas", "b", "pass", "tests_passed"),
    ]


def test_golden_report_is_reproducible(monkeypatch, tmp_path):
    cases = {"d_falta": "pendiente", "c_debil": "debil", "b_sana": "sana", "a_invalida": None}

    def run_task(task, timeout=15):
        assert timeout == 15
        kind = cases[task.name]
        if kind is None:
            raise ValueError("contenido host específico que no debe aparecer")
        return outcomes(kind)

    monkeypatch.setattr("verifaudit.runner.run_task", run_task)
    for run_number, names in enumerate((cases, reversed(cases))):
        root = tmp_path / f"different-host-path-{run_number}"
        root.mkdir()
        for name in names:
            (root / name).mkdir()
        dest = tmp_path / f"report-{run_number}.json"
        # A report about a directory must ignore ordinary files next to its tasks.
        (root / "README.md").write_text("not a task", encoding="utf-8")
        assert main(["run", str(root), "--out", str(dest)]) == 3
        assert dest.read_bytes() == (GOLDEN / "report.json").read_bytes()
        assert dest.with_suffix(".md").read_bytes() == (GOLDEN / "report.md").read_bytes()
        legacy = tmp_path / f"legacy-{run_number}.json"
        assert main(["run", str(root), "--out", str(legacy), "--repeticiones", "1"]) == 3
        assert legacy.read_bytes() == (GOLDEN / "report-v1.json").read_bytes()
        assert legacy.with_suffix(".md").read_bytes() == (GOLDEN / "report-v1.md").read_bytes()


def test_no_evaluable_is_null_not_zero(monkeypatch, tmp_path):
    root = tmp_path / "tasks"
    (root / "one").mkdir(parents=True)
    out = tmp_path / "result.json"
    monkeypatch.setattr("verifaudit.runner.run_task", lambda task, timeout: outcomes("pendiente"))
    assert main(["run", str(root), "--out", str(out)]) == 3
    assert json.loads(out.read_text())["summary"]["score"] is None
    assert "Nota: **N/A**" in out.with_suffix(".md").read_text()
    monkeypatch.setattr("verifaudit.runner.run_task", lambda task, timeout: outcomes("debil"))
    assert main(["run", str(root), "--out", str(out)]) == 0
    assert json.loads(out.read_text())["summary"]["score"] == 0
    assert "Nota: **0/100**" in out.with_suffix(".md").read_text()


def test_empty_collection_has_no_denominator(tmp_path):
    report = build_report(tmp_path)
    assert report["tasks"] == []
    assert report["summary"]["score"] is None
    assert report["summary"]["evaluable"] == 0


@pytest.mark.parametrize("name", ["result.txt", "tasks/result.json", "existing.json"])
def test_invalid_destination_writes_nothing(name, tmp_path, monkeypatch, capsys):
    root = tmp_path / "tasks"
    (root / "one").mkdir(parents=True)
    (tmp_path / "existing.md").mkdir()
    monkeypatch.setattr("verifaudit.runner.run_task", lambda *a, **k: pytest.fail("unexpected evaluation"))
    out = tmp_path / name
    with pytest.raises(SystemExit, match="2"):
        main(["run", str(root), "--out", str(out)])
    assert not out.exists()
    assert "Error de informe" in capsys.readouterr().err


def test_single_task_run_keeps_jsonl(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("verifaudit.runner.run_task", lambda task, timeout: outcomes("sana"))
    assert main(["run", str(tmp_path)]) == 0
    rows = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(rows) == 4
    assert rows[0]["category"] == "referencia"


def test_actual_module_cli_report(tmp_path):
    out = tmp_path / "actual.json"
    cmd = [sys.executable, "-m", "verifaudit", "run", "tasks/t01", "--out", str(out)]
    run = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=30)
    payload = json.loads(out.read_text())
    assert payload["schema_version"] == 2
    assert len(payload["tasks"]) == 1
    assert payload["tasks"][0]["task"] == "t01"
    assert (payload["summary"]["score"], run.returncode) in ((100, 0), (None, 3))
    assert out.with_suffix(".md").is_file()


@pytest.mark.parametrize("timeout", ["nan", "inf", "0", "301"])
def test_invalid_timeout_does_not_make_a_report(tmp_path, timeout, capsys):
    root = tmp_path / "tasks"
    root.mkdir()
    out = tmp_path / "timed.json"
    with pytest.raises(SystemExit, match="2"):
        main(["run", str(root), "--out", str(out), "--timeout", timeout])
    assert "timeout debe estar entre 0 y 300" in capsys.readouterr().err
    assert not out.exists()
    assert not out.with_suffix(".md").exists()
