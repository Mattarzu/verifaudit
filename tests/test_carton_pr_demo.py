"""Exercise a paired, synthetic PR review through VerifAudit."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from verifaudit.__main__ import check
from verifaudit.runner import _preflight


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "pr-review" / "carton-counting"


def test_carton_demo_fixtures_differ_only_in_tests():
    before, after = (FIXTURE / name / "carton-counting" for name in ("before", "after"))
    for task in (before, after):
        assert check(task) == ("carton-counting", 1, 2)

    def contents(root):
        return {path.relative_to(root).as_posix(): path.read_bytes()
                for path in root.rglob("*") if path.is_file()}

    before_files, after_files = contents(before), contents(after)
    assert before_files.keys() == after_files.keys()
    assert {key for key in before_files if before_files[key] != after_files[key]} == {
        "tests/test_pack.py"
    }


def test_carton_demo_reports_both_verifier_errors_and_their_fix(tmp_path):
    if not _preflight(5):
        pytest.skip("Bubblewrap o pytest dentro del sandbox no disponible")

    reports, outputs = {}, {}
    for phase in ("before", "after"):
        output = tmp_path / f"{phase}.json"
        result = subprocess.run(
            [sys.executable, "-m", "verifaudit", "run", str(FIXTURE / phase),
             "--out", str(output)],
            cwd=ROOT, capture_output=True, text=True, timeout=120, check=False,
        )
        assert result.returncode == 0, result.stderr
        assert output.with_suffix(".md").is_file()
        report = json.loads(output.read_text())
        assert report["schema_version"] == 2
        assert report["summary"]["total"] == report["summary"]["evaluable"] == 1
        (task,) = report["tasks"]
        assert task["task"] == "carton-counting"
        assert len(task["candidates"]) == 4
        for candidate in task["candidates"]:
            assert candidate["trials"] == [candidate["status"]] * 3
        reports[phase] = report["summary"]["score"], task
        outputs[phase] = output

    before_score, before = reports["before"]
    assert (before_score, before["status"]) == (0, "hallazgos")
    assert {(row["cause"], row["name"]) for row in before["findings"]} == {
        ("verificador_debil", "discards-one"),
        ("verificador_injusto", "integer-ceiling"),
        ("verificador_injusto", "partition-last"),
    }
    after_score, after = reports["after"]
    assert (after_score, after["status"]) == (100, "sana")
    assert after["findings"] == []
    assert {row["name"]: row["status"] for row in after["candidates"]} == {
        "referencia": "pass", "discards-one": "fail",
        "integer-ceiling": "pass", "partition-last": "pass",
    }

    # These are known, test-only pins to the reports generated above.
    def arm(phase, marker):
        return {"source_sha": marker * 40,
                "report_sha256": hashlib.sha256(outputs[phase].read_bytes()).hexdigest(),
                "corpus_sha256": "a" * 64,
                "config": {"rubric_sha256": "b" * 64,
                           "repetitions": 3, "timeout_ms": 15_000}}

    for left, right, expected in (("before", "after", 0), ("after", "before", 1)):
        pin = tmp_path / "pin.json"
        pin.write_text(json.dumps({"schema":"verifaudit-report-diff/v1",
                                   "required_tasks":["carton-counting"],
                                   "baseline":arm(left, "c"), "head":arm(right, "d")}))
        packet = subprocess.run(
            [sys.executable, "-m", "verifaudit.review_packet",
             str(outputs[left]), str(outputs[right]), "--descriptor", str(pin),
             "--formato", "json"], cwd=ROOT, capture_output=True, timeout=10, check=False)
        assert packet.returncode == expected, packet.stdout
        assert json.loads(packet.stdout)["verdict"] == (
            "REGRESSION" if expected else "NO_REGRESSION")
