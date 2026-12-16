import json
import subprocess
import sys
from pathlib import Path

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "report_diff"
ROOT = FIX.parents[1]


def run(module, head, anchor=None, style=None):
    argv = [sys.executable, "-m", "verifaudit." + module,
            str(FIX / "baseline.json"), str(FIX / head)]
    if anchor is not None:
        argv += ["--descriptor", str(FIX / anchor)]
    if style:
        argv += ["--formato", style]
    return subprocess.run(argv, cwd=ROOT, capture_output=True, check=False, timeout=10)


def test_native_codes_and_exact_json():
    cases = [
        ("head.json", "descriptor.json", 1, "REGRESSION"),
        ("baseline.json", "descriptor-same.json", 0, "NO_REGRESSION"),
        ("head.json", "descriptor-same.json", 2, "INVALID"),
        ("head.json", None, 3, "INCONCLUSIVE"),
    ]
    for head, pin, code, status in cases:
        native = run("report_diff", head, pin)
        packet = run("review_packet", head, pin, "json")
        assert native.returncode == packet.returncode == code
        assert native.stdout == packet.stdout and not packet.stderr
        assert json.loads(packet.stdout)["verdict"] == status


def test_html_shows_regression_and_coverage_together():
    result = run("review_packet", "head.json", "descriptor.json", "html")
    html = result.stdout.decode()
    assert result.returncode == 1
    assert "Aceptó un resultado incorrecto" in html
    assert "dejó una tarea sin evidencia evaluable" in html
    assert "no prueba ejecución, identidad" in html
    assert "<script" not in html
    assert "SHA-256 del descriptor" in html


def test_markdown_success_is_not_approval():
    result = run("review_packet", "baseline.json", "descriptor-same.json")
    assert result.returncode == 0
    assert "No equivale a aprobación" in result.stdout.decode()


def test_wrong_pin_does_not_show_scope_or_paths():
    result = run("review_packet", "head.json", "descriptor-same.json", "html")
    assert result.returncode == 2
    assert b"report_hash_mismatch" in result.stdout
    assert str(FIX).encode() not in result.stdout
    assert b"SHA-256 del descriptor</dt>" not in result.stdout


def test_html_labels_are_literal():
    from verifaudit.review_packet import html
    from verifaudit.report_diff.__main__ import outcome
    result = outcome("REGRESSION", "task_regressed", [
        {"task": "<ficha>", "code": "new_risk", "cause": "verificador_injusto",
         "category": "alternativas", "name": "<alternativa>"}])
    page = html(result, None)
    assert "&lt;ficha&gt;" in page and "&lt;alternativa&gt;" in page
    assert "<ficha>" not in page and "Rechazó una solución válida" in page


def test_report_does_not_accept_a_decisive_conflict_between_trials_and_findings():
    from verifaudit.report_diff.__main__ import Invalid, report
    import pytest
    for category, status in (("mutantes", "pass"), ("alternativas", "fail")):
        data = {"schema_version":2, "tasks":[{"task":"packing","status":"sana",
                "findings":[], "candidates":[{"category":category,"name":"packed",
                "status":status,"reason":"","trials":[status,status,status]}]}],
                "summary":{"total":1,"evaluable":1,"score":100,"counts":{
                    "sana":1,"hallazgos":0,"no_evaluable":0,"tarea_invalida":0}}}
        with pytest.raises(Invalid, match="inconsistent_trials"):
            report(json.dumps(data).encode())
        data["tasks"][0]["candidates"][0]["status"] = "no_evaluable"
        with pytest.raises(Invalid, match="inconsistent_trials"):
            report(json.dumps(data).encode())
