"""VerifAudit stage 3: reasoned classification, no numeric score."""
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from verifaudit.audit import audit_task, classify


@dataclass(frozen=True)
class Candidate:
    category: str
    name: str
    status: str
    reason: str = ""


def example():
    return [
        Candidate("referencia", "referencia", "pass"),
        Candidate("mutantes", "bad", "fail", "assertion"),
        Candidate("alternativas", "a", "pass"),
        Candidate("alternativas", "b", "pass"),
    ]


def change_at(results, index, *, status):
    old = results[index]
    results[index] = Candidate(old.category, old.name, status, "assertion")
    return results


def test_healthy_task_and_no_score():
    result = classify(example())
    assert result.status == "sana"
    assert result.findings == ()
    assert result.to_dict() == {"status": "sana", "findings": ()}


@pytest.mark.parametrize(
    ("index", "status", "expected_state", "cause"),
    [
        (0, "fail", "tarea_invalida", "referencia_falla"),
        (1, "pass", "hallazgos", "verificador_debil"),
        (2, "fail", "hallazgos", "verificador_injusto"),
    ],
)
def test_two_sided_outcomes(index, status, expected_state, cause):
    result = classify(change_at(example(), index, status=status))
    assert result.status == expected_state
    assert [finding.cause for finding in result.findings] == [cause]


def test_unknown_is_never_healthy_even_with_other_findings():
    rows = change_at(example(), 1, status="pass")
    rows = change_at(rows, 2, status="no_evaluable")
    result = classify(rows)
    assert result.status == "no_evaluable"
    assert {finding.cause for finding in result.findings} == {"no_evaluable", "verificador_debil"}


def test_reference_failure_is_invalid_and_does_not_hide_other_findings():
    rows = change_at(example(), 0, status="fail")
    rows = change_at(rows, 2, status="no_evaluable")
    result = classify(rows)
    assert result.status == "tarea_invalida"
    assert {finding.cause for finding in result.findings} == {"referencia_falla", "no_evaluable"}


@pytest.mark.parametrize("rows", [
    [],
    example()[:3],
    example() + [example()[0]],
    example() + [Candidate("mutantes", "other", "timeout")],
    example() + [Candidate("otra", "x", "pass")],
    example() + [Candidate("mutantes", "", "pass")],
])
def test_incomplete_or_malformed_evidence_fails_closed(rows):
    result = classify(rows)
    assert result.status == "no_evaluable"
    assert "no_evaluable" in {finding.cause for finding in result.findings}


def test_findings_are_deterministic_independent_of_runner_order():
    rows = change_at(change_at(example(), 1, status="pass"), 2, status="fail")
    assert classify(rows) == classify(reversed(rows))


def test_wrapper_uses_runner_contract(monkeypatch, tmp_path):
    import sys

    calls = []
    module = SimpleNamespace(run_task=lambda task, timeout: calls.append((task, timeout)) or example())
    monkeypatch.setitem(sys.modules, "verifaudit.runner", module)
    assert audit_task(tmp_path, timeout=4).status == "sana"
    assert calls == [(tmp_path, 4)] * 3


def test_real_runner_two_sided_fixtures():
    from pathlib import Path

    from verifaudit.runner import _preflight

    if not _preflight(5):
        pytest.skip("Bubblewrap o pytest dentro del sandbox no disponible")
    root = Path(__file__).resolve().parent.parent
    healthy = audit_task(root / "tasks" / "t01")
    weak = audit_task(root / "fixtures" / "audit_cases" / "weak")
    unfair = audit_task(root / "fixtures" / "audit_cases" / "unfair")
    assert healthy.status == "sana"
    assert [(finding.cause, finding.name) for finding in weak.findings] == [
        ("verificador_debil", "absoluto")
    ]
    assert weak.status == "hallazgos"
    assert unfair.status == "hallazgos"
    assert {(finding.cause, finding.name) for finding in unfair.findings} == {
        ("verificador_injusto", "condicional"),
        ("verificador_injusto", "saturacion"),
    }


def test_audit_cli_reports_machine_readable_result():
    import json
    from pathlib import Path
    import subprocess
    import sys

    from verifaudit.runner import _preflight

    root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        [sys.executable, "-m", "verifaudit", "audit", str(root / "tasks" / "t01")],
        cwd=root,
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    payload = json.loads(result.stdout)
    if _preflight(5):
        assert result.returncode == 0, result.stderr
        assert payload["status"] == "sana"
        assert payload["findings"] == []
        assert all(len(row["trials"]) == 3 for row in payload["candidates"])
    else:
        assert result.returncode == 3, result.stderr
        assert payload["status"] == "no_evaluable"
        assert all(f["cause"] == "no_evaluable" for f in payload["findings"])


def test_disagreement_is_an_environment_finding(monkeypatch, tmp_path):
    rows = iter([example(), change_at(example(), 1, status="pass"), example()])
    monkeypatch.setattr("verifaudit.runner.run_task", lambda *a, **k: next(rows))
    outcome = audit_task(tmp_path)
    assert outcome.status == "no_evaluable"
    assert [(f.cause, f.name) for f in outcome.findings] == [("entorno", "bad"), ("no_evaluable", "")]
    mutant = next(r for r in outcome.candidates if r.name == "bad")
    assert mutant.status == "inestable"
    assert mutant.trials == ("fail", "pass", "fail")


def test_any_no_evaluable_prevents_pass_even_with_disagreement(monkeypatch, tmp_path):
    rows = iter([example(), change_at(example(), 1, status="pass"),
                 change_at(example(), 1, status="no_evaluable")])
    monkeypatch.setattr("verifaudit.runner.run_task", lambda *a, **k: next(rows))
    outcome = audit_task(tmp_path)
    assert outcome.status == "no_evaluable"
    assert [(f.cause, f.name) for f in outcome.findings] == [("no_evaluable", ""), ("no_evaluable", "bad")]
    mutant = next(r for r in outcome.candidates if r.name == "bad")
    assert mutant.trials == ("fail", "pass", "no_evaluable")


def test_duplicate_in_only_one_trial_is_not_erased(monkeypatch, tmp_path):
    rows = iter([example(), example() + [example()[0]], example()])
    monkeypatch.setattr("verifaudit.runner.run_task", lambda *a, **k: next(rows))
    result = audit_task(tmp_path)
    assert result.status == "no_evaluable"
    assert result.candidates[0].trials == ("pass", "no_evaluable", "pass")


def test_runner_reuses_no_candidate_work_directory(monkeypatch):
    import json
    from pathlib import Path
    from verifaudit import runner

    paths = set()

    def fake_run(args, **kwargs):
        bind = (idx for idx, elem in enumerate(args) if elem == "--bind")
        work_at, result_at = next(bind), next(bind)
        work, results = Path(args[work_at + 1]), Path(args[result_at + 1])
        assert work not in paths
        paths.add(work)
        assert work.is_dir() and (work / "tests").is_dir()
        (results / "report.json").write_text(json.dumps({
            "exitstatus": 0, "seen": [["call", "passed"]], "collect_errors": [],
        }))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(runner, "_preflight", lambda _: True)
    monkeypatch.setattr(runner.subprocess, "run", fake_run)
    task = Path(__file__).resolve().parents[1] / "tasks" / "t01"
    result = audit_task(task)
    assert len(paths) == 12 and len(result.candidates) == 4
    assert all(row.trials == ("pass", "pass", "pass") for row in result.candidates)
    assert all(not work.exists() for work in paths)


@pytest.mark.parametrize("value", ["0", "6"])
def test_cli_rejects_repetitions_outside_range(value, tmp_path):
    from verifaudit.__main__ import main
    with pytest.raises(SystemExit, match="2"):
        main(["audit", str(tmp_path), "--repeticiones", value])
