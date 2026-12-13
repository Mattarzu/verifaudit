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


def _classified_rows(mutants, *, reference="pass", alternative="pass"):
    row = runner.CandidateResult
    return [
        row("referencia", "ref", reference, ""),
        *mutants,
        row("alternativas", "a", alternative, ""),
        row("alternativas", "b", "pass", ""),
    ]


@pytest.mark.parametrize(
    "negative_status, reference, alternative, expected, other",
    [
        ("absent", "pass", "pass", "no_evaluable", {"revisar"}),
        ("fail", "pass", "pass", "sana", {"revisar"}),
        ("pass", "pass", "pass", "hallazgos", {"revisar", "verificador_debil"}),
        ("no_evaluable", "pass", "pass", "no_evaluable", {"revisar"}),
        ("inestable", "pass", "pass", "no_evaluable", {"revisar", "entorno"}),
        ("absent", "pass", "fail", "no_evaluable", {"revisar", "verificador_injusto"}),
        ("absent", "fail", "pass", "tarea_invalida", {"revisar", "referencia_falla"}),
        ("invalid", "pass", "pass", "no_evaluable", {"revisar"}),
    ],
)
def test_control_requirement_preserves_findings(negative_status, reference, alternative, expected, other):
    from verifaudit.audit import classify

    row = runner.CandidateResult
    mutants = [row("mutantes", "equivalent", "fail", "", True)]
    if negative_status != "absent":
        mutants.append(row("mutantes", "negative", negative_status, "fixture"))
    result = classify(_classified_rows(mutants, reference=reference, alternative=alternative))
    assert result.status == expected
    details = {(item.cause, item.detail) for item in result.findings}
    assert ("revisar", "declarado equivalente pero falló") in details
    without_control = negative_status not in {"pass", "fail"}
    assert (("no_evaluable", "sin controles negativos evaluables") in details) is without_control
    assert {item.cause for item in result.findings} == other | (
        {"no_evaluable"} if negative_status not in {"pass", "fail"} else set()
    )


def test_no_controls_keeps_missing_group_and_duplicate_is_not_unique():
    from verifaudit.audit import classify

    absent = classify(_classified_rows([]))
    only, = absent.findings
    assert (absent.status, only.category, only.detail) == (
        "no_evaluable", "mutantes", "conjunto de candidatos incompleto o ambiguo"
    )
    repeated = runner.CandidateResult("mutantes", "same", "fail", "fixture")
    duplicate = classify(_classified_rows([repeated, repeated]))
    assert duplicate.status == "no_evaluable"
    assert {item.detail for item in duplicate.findings} == {
        "identidad duplicada", "sin controles negativos evaluables"
    }


@pytest.mark.parametrize("repetitions", [1, 3])
@pytest.mark.parametrize("mixed", [False, True])
def test_equivalents_without_control_preserve_coverage_and_na(monkeypatch, tmp_path, repetitions, mixed):
    root = tmp_path / "tasks"
    names = ("equivalents", "healthy", "weak") if mixed else ("equivalents",)
    for name in names:
        (root / name).mkdir(parents=True)
    row = runner.CandidateResult

    def run(task, timeout):
        if task.name == "equivalents":
            mutants = [row("mutantes", "review", "pass", "", True)]
        else:
            status = "fail" if task.name == "healthy" else "pass"
            mutants = [row("mutantes", "negative", status, "fixture")]
        return _classified_rows(mutants)

    monkeypatch.setattr(runner, "run_task", run)
    first = build_report(root, repetitions=repetitions)
    assert first == build_report(root, repetitions=repetitions)
    assert first["summary"]["score"] == (50 if mixed else None)
    assert first["summary"]["evaluable"] == (2 if mixed else 0)
    excluded = first["tasks"][0]
    assert excluded["task"] == "equivalents" and excluded["status"] == "no_evaluable"
    assert {f["cause"] for f in excluded["findings"]} == {"revisar", "no_evaluable"}
    assert ("Nota: **50/100**" if mixed else "Nota: **N/A**") in render_markdown(first)
