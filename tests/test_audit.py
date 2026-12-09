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
    assert calls == [(tmp_path, 4)]


def test_real_runner_two_sided_fixtures():
    from pathlib import Path

    from verifaudit.runner import _preflight

    if not _preflight(5):
        pytest.skip("bwrap no disponible; los resultados simulados se prueban arriba")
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
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    if _preflight(5):
        assert payload == {"status": "sana", "findings": []}
    else:
        assert payload["status"] == "no_evaluable"
        assert all(f["cause"] == "no_evaluable" for f in payload["findings"])
