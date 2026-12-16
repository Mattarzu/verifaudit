"""End-to-end evidence contracts, including ambiguous and negative cases."""
import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from verifaudit.performance.report import build, check_pr, decision, html_report, serialize

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "fixtures/report_diff"
B = REPORTS / "baseline.json"
H = REPORTS / "head.json"
PAIR = REPORTS / "descriptor.json"
SAME = REPORTS / "descriptor-same.json"


def run(*args):
    return subprocess.run([sys.executable, "-B", "-m", "verifaudit", "perf", *args],
                          capture_output=True, text=True, cwd=ROOT, timeout=15)


def test_summary_covers_both_domains_and_independent_checks():
    p = run()
    assert p.returncode == 0 and not p.stderr
    r = json.loads(p.stdout)
    assert r["schema"] == "verifaudit-performance/v1" and r["pr"] is None
    assert r["verdict"] == "NO_REGRESSION"
    assert r["store_day"]["false_accepts_before"] == 10
    assert r["order_reload"]["audit"]["status"] == "sana"
    assert [c["name"] for c in r["scenarios"]] == ["ranking", "catalog"]
    for c, failures, rows in zip(r["scenarios"], (80, 68), (5050, 1810), strict=True):
        assert c["audit"]["status"] == "sana"
        assert len(c["observations"]) == 4
        assert c["optimized"]["mismatches"] == 0
        assert c["alternative"]["candidate"]["rows_returned"] == rows
        assert c["faulty"]["first_failure"]["action"] == 21
        assert c["faulty"]["mismatches"] == failures
        a, b = c["optimized"]["baseline"], c["optimized"]["candidate"]
        assert (a["reads"], b["reads"], a["rows_returned"], b["rows_returned"]) == (1055, 100, 1910, 955)
        assert a["writes"] == b["writes"] == 100
    assert "SELECT " not in p.stdout and "INSERT " not in p.stdout


@pytest.mark.parametrize("args,code,status", [
    (["--variant", "faulty"], 1, "REGRESSION"),
    (["--limit", "1", "--scenario", "ranking"], 3, "INCONCLUSIVE"),
    (["--limit", "1", "--scenario", "ranking", "--variant", "faulty"], 3, "INCONCLUSIVE"),
    (["--pr", B, H], 3, "INCONCLUSIVE"),
    (["--pr", B, H, "--descriptor", PAIR], 1, "REGRESSION"),
    (["--pr", B, B, "--descriptor", SAME], 0, "NO_REGRESSION"),
    (["--pr", B, H, "--descriptor", SAME], 2, "INVALID"),
    (["--descriptor", PAIR], 2, "INVALID"),
    (["--pr", B, REPORTS / "missing.json"], 2, "INVALID"),
    (["--pr", B, B, "--descriptor", SAME, "--variant", "faulty"], 1, "REGRESSION"),
])
def test_exit_codes_are_composed_without_approving_an_unknown_pr(args, code, status):
    p = run(*args)
    assert p.returncode == code and json.loads(p.stdout)["verdict"] == status
    assert str(ROOT) not in p.stdout


@pytest.mark.parametrize("value", ["0", "-1", "21", "1.2", "oops"])
def test_bad_limit_has_no_stdout(value):
    p = run("--limit", value)
    assert p.returncode == 2 and p.stderr and not p.stdout


def test_invalid_parameters_and_missing_pr_evidence():
    for opts in ({"limit": True}, {"scenario": "bogus"}, {"selection": "alternative"}):
        with pytest.raises(ValueError):
            build(**opts)
    assert check_pr([])["verdict"] == "INVALID"
    assert check_pr([B])["verdict"] == "INVALID"
    assert check_pr([B, H])["reason"] == "missing_anchor"


def test_pr_symlink_is_rejected(tmp_path):
    link = tmp_path / "report.json"
    link.symlink_to(B)
    assert check_pr([link, B], SAME)["verdict"] == "INVALID"


def test_budget_and_missing_evidence():
    d = build("catalog")
    cases, store, order = d["scenarios"], d["store_day"], d["order_reload"]
    def result():
        return decision(cases, "optimized", store, order, None)
    assert result() == "NO_REGRESSION"
    assert decision([], "optimized", store, order, None) == "INCONCLUSIVE"
    for key in ("reads", "writes"):
        data = cases[0]["optimized"]
        old = data["candidate"][key]
        data["candidate"][key] = data["baseline"][key] + 1
        assert result() == "REGRESSION"
        data["candidate"][key] = old
    store["false_rejects_after"] += 1
    assert result() == "REGRESSION"
    store["false_rejects_after"] -= 1
    order["audit"]["status"] = "hallazgos"
    assert result() == "INCONCLUSIVE"
    cases[0]["audit"]["status"] = "tarea_invalida"
    assert result() == "INVALID"


def test_html_embeds_only_inert_json():
    r = build("ranking")
    r["test"] = '</script><img src="x"> & café \u2028'
    html = html_report(r)
    raw = re.search('<script id="payload" type="application/json">(.*?)</script>', html).group(1)
    assert "<" not in raw and "&" not in raw
    assert json.loads(raw) == json.loads(serialize(r))
    assert "__VA_PAYLOAD__" not in html and '<script src=' not in html
    assert "default-src 'none'" in html


def test_markdown_contains_metrics_and_counterexample():
    p = run("--format", "md", "--scenario", "catalog")
    assert p.returncode == 0 and "1910 → 955" in p.stdout
    assert "acción 21" in p.stdout and "SKU01" in p.stdout
    assert "P-001" in p.stdout and "ranking" not in p.stdout


def test_custom_case_uses_real_classifier_and_hides_examples():
    from verifaudit.performance.deposits import evaluate
    report = evaluate()
    assert report["verdict"] == "NO_REGRESSION"
    case = report["case"]
    assert case["audit"]["status"] == "sana"
    assert case["optimized"]["baseline"]["reads"] == 8
    assert case["optimized"]["candidate"]["reads"] == 4
    assert case["faulty"]["first_failure"]["expected"] == ["[omitido]"]
    assert case["faulty"]["mismatches"] == 3


def test_custom_case_detects_bad_reference_surviving_control_and_missing_data():
    from verifaudit.performance.deposits import evaluate, despues, sin_vacios
    def valid(db, event):
        return despues(db, event)
    def wrong(db, event):
        return sin_vacios(db, event)
    assert evaluate(baseline=wrong)["verdict"] == "INVALID"
    assert evaluate(candidate=wrong)["verdict"] == "REGRESSION"
    assert evaluate(faulty=valid)["verdict"] == "INCONCLUSIVE"
    assert evaluate(events=())["verdict"] == "INCONCLUSIVE"
    with pytest.raises(ValueError):
        evaluate(alternative=despues)
