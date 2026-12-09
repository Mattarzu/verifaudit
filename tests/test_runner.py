import json
import os
from pathlib import Path
import subprocess

import pytest

from verifaudit import runner

ROOT = Path(__file__).resolve().parents[1]


def test_declared_mounts_and_sandbox_policy(tmp_path):
    args = runner.sandbox_args(tmp_path / "work", tmp_path / "results", tmp_path / "plugin", tmp_path / "tests")
    assert args[0] == "/usr/bin/bwrap"
    assert all(flag in args for flag in ("--unshare-all", "--die-with-parent", "--clearenv"))
    mounts = [(args[i + 1], args[i + 2]) for i, v in enumerate(args[:-2]) if v in ("--ro-bind", "--bind")]
    allowed = set(runner.SYSTEM_MOUNTS)
    assert all(source == target for source, target in mounts if source in allowed)
    assert {target for source, target in mounts if source not in allowed} == {
        "/work", "/work/tests", "/results", "/plugin/verifaudit_plugin.py"
    }
    assert (str(tmp_path / "work"), "/work") in mounts
    assert str(ROOT / "tasks" / "t01" / "referencia") not in args
    assert str(Path.home()) not in args
    assert "/nonexistent" in args
    assert "--share-net" not in args


def test_missing_bwrap_is_never_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "BWRAP", tmp_path / "no-bwrap")
    results = runner.run_task(ROOT / "tasks" / "t01")
    assert [item.status for item in results] == ["no_evaluable"] * 4
    assert all(item.reason == "sandbox_unavailable" for item in results)


def test_failed_preflight_is_never_pass(monkeypatch):
    monkeypatch.setattr(runner, "_preflight", lambda _: False)
    results = runner.run_task(ROOT / "tasks" / "t01")
    assert all(item.status == "no_evaluable" for item in results)


@pytest.mark.parametrize(
    ("rc", "record", "expected"),
    [
        (0, {"exitstatus": 0, "seen": [["setup", "passed"], ["call", "passed"], ["teardown", "passed"]], "collect_errors": []}, ("pass", "tests_passed")),
        (1, {"exitstatus": 1, "seen": [["setup", "passed"], ["call", "failed"], ["teardown", "passed"]], "collect_errors": []}, ("fail", "test_assertion")),
        (1, {"exitstatus": 1, "seen": [["setup", "failed"]], "collect_errors": []}, ("no_evaluable", "setup_or_teardown")),
        (1, {"exitstatus": 1, "seen": [["setup", "passed"], ["call", "failed"]], "collect_errors": ["failed"]}, ("no_evaluable", "collection_error")),
        (0, {"exitstatus": 0, "seen": [["setup", "skipped"]], "collect_errors": []}, ("no_evaluable", "setup_or_teardown")),
        (5, {"exitstatus": 5, "seen": [], "collect_errors": []}, ("no_evaluable", "no_tests_or_collection")),
        (1, None, ("no_evaluable", "missing_report")),
        (0, {"exitstatus": 1, "seen": [], "collect_errors": []}, ("no_evaluable", "invalid_report")),
    ],
)
def test_classify_without_fabricating_pass(rc, record, expected):
    assert runner._classify(rc, record) == expected


def test_timeout_no_evaluable(monkeypatch):
    monkeypatch.setattr(runner, "_preflight", lambda _: True)

    def expired(*args, **kwargs):
        raise subprocess.TimeoutExpired("fixture", 0.01)

    monkeypatch.setattr(runner.subprocess, "run", expired)
    assert all(r.reason == "timeout" and r.status == "no_evaluable"
               for r in runner.run_task(ROOT / "tasks" / "t01", timeout=.01))


@pytest.mark.parametrize("value", [0, -1, float("nan"), float("inf"), 301])
def test_invalid_timeout(value):
    with pytest.raises(ValueError):
        runner.run_task(ROOT / "tasks" / "t01", timeout=value)


def test_cli_available_or_fail_closed_and_source_unchanged(tmp_path):
    import hashlib
    import shutil

    task = tmp_path / "task"
    shutil.copytree(ROOT / "tasks" / "t01", task)
    before = {str(p.relative_to(task)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in task.rglob("*") if p.is_file()}
    completed = subprocess.run([os.sys.executable, "-m", "verifaudit", "run", str(task)],
                               cwd=ROOT, text=True, capture_output=True, check=False)
    assert completed.returncode == 0, completed.stderr
    got = [json.loads(line) for line in completed.stdout.splitlines()]
    assert len(got) == 4
    if runner._preflight(5):
        assert [r["status"] for r in got] == ["pass", "fail", "pass", "pass"]
    else:
        assert [r["status"] for r in got] == ["no_evaluable"] * 4
    assert before == {str(p.relative_to(task)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in task.rglob("*") if p.is_file()}


@pytest.mark.skipif(not runner._preflight(5), reason="bwrap namespace not available here")
@pytest.mark.parametrize(("test_source", "expected_reason"), [
    ("import pytest\n@pytest.mark.skip(reason='synthetic')\ndef test_x(): pass\n", "setup_or_teardown"),
    ("import pytest\n@pytest.fixture(autouse=True)\ndef broken(): raise RuntimeError('synthetic setup')\ndef test_x(): pass\n", "setup_or_teardown"),
    ("def test_x(:\n", "collection_error"),
    ("def helper(): pass\n", "no_tests_or_collection"),
])
def test_real_benign_inconclusive_tests_do_not_become_fail_or_pass(
    tmp_path, test_source, expected_reason
):
    import shutil
    task = tmp_path / "task"
    shutil.copytree(ROOT / "tasks" / "t01", task)
    (task / "tests" / "test_sample.py").write_text(test_source)
    result = runner.run_task(task)
    assert all(item.status == "no_evaluable" and item.reason == expected_reason for item in result)
