import json
import os
from pathlib import Path
import subprocess

import pytest

from verifaudit import runner

ROOT = Path(__file__).resolve().parents[1]


def test_system_mounts_exact_literal_without_path_patching():
    # This catches source edits to SYSTEM_MOUNTS even if the sandbox is unavailable.
    assert runner.SYSTEM_MOUNTS == (
        "/usr", "/lib", "/lib64", "/bin", "/sbin",
        "/etc/ld.so.cache", "/etc/alternatives",
    )
    assert runner._SYSTEM_MOUNT_ALLOWLIST == (
        "/usr", "/lib", "/lib64", "/bin", "/sbin",
        "/etc/ld.so.cache", "/etc/alternatives",
    )


def test_declared_mounts_and_sandbox_policy(tmp_path, monkeypatch):
    # Inspect the command only. Neither this test nor the fake paths are
    # ever executed/mounted.
    system = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives")
    monkeypatch.setattr(Path, "exists", lambda p: str(p) in system)
    work, results, plugin, tests = (tmp_path / name for name in ("work", "results", "plugin", "tests"))
    args = runner.sandbox_args(work, results, plugin, tests)
    system_binds = [arg for path in system for arg in ("--ro-bind", path, path)]
    assert args == [
        "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--new-session",
        "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--dir", "/work", "--dir", "/results", "--dir", "/plugin",
        *system_binds,
        "--bind", str(work), "/work",
        "--ro-bind", str(tests), "/work/tests",
        "--bind", str(results), "/results",
        "--ro-bind", str(plugin), "/plugin/verifaudit_plugin.py",
        "--chdir", "/work", "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/nonexistent", "--setenv", "PYTHONPATH", "/plugin",
        "--setenv", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1",
        "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "/usr/bin/python3", "-m", "pytest", "-q", "-p", "verifaudit_plugin",
        "-p", "no:cacheprovider", "tests",
    ]


def test_missing_bwrap_is_never_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "BWRAP", tmp_path / "no-bwrap")
    results = runner.run_task(ROOT / "tasks" / "t01")
    assert [item.status for item in results] == ["no_evaluable"] * 4
    assert all(item.reason == "sandbox_unavailable" for item in results)


def test_failed_preflight_is_never_pass(monkeypatch):
    monkeypatch.setattr(runner, "_preflight", lambda _: False)
    results = runner.run_task(ROOT / "tasks" / "t01")
    assert all(item.status == "no_evaluable" for item in results)


def test_pytest_missing_inside_sandbox_fails_closed(tmp_path, monkeypatch):
    fake_binary = tmp_path / "bwrap"
    fake_binary.touch()
    monkeypatch.setattr(runner, "BWRAP", fake_binary)
    calls = []

    def failed_probe(argv, **kwargs):
        calls.append(argv)
        assert argv[-5:] == ["--", "/usr/bin/python3", "-m", "pytest", "--version"]
        assert "--unshare-all" in argv and "--clearenv" in argv
        assert argv[argv.index("--dev") + 1] == "/dev"
        return subprocess.CompletedProcess(argv, returncode=1)

    monkeypatch.setattr(runner.subprocess, "run", failed_probe)
    outcomes = runner.run_task(ROOT / "tasks" / "t01")
    assert len(calls) == 1  # No candidate was launched.
    assert len(outcomes) == 4
    assert all(r.status == "no_evaluable" and r.reason == "sandbox_unavailable" for r in outcomes)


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
    got = [json.loads(line) for line in completed.stdout.splitlines()]
    assert len(got) == 4
    if runner._preflight(5):
        assert completed.returncode == 0, completed.stderr
        assert [r["status"] for r in got] == ["pass", "fail", "pass", "pass"]
    else:
        assert completed.returncode == 3, completed.stderr
        assert [r["status"] for r in got] == ["no_evaluable"] * 4
        assert all(r["reason"] == "sandbox_unavailable" for r in got)
    assert before == {str(p.relative_to(task)): hashlib.sha256(p.read_bytes()).hexdigest()
                      for p in task.rglob("*") if p.is_file()}


@pytest.mark.skipif(not runner._preflight(5), reason="Bubblewrap or pytest inside its sandbox is unavailable")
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

@pytest.mark.skipif(not runner._preflight(5), reason="Bubblewrap or pytest inside its sandbox is unavailable")
def test_real_sandbox_hides_unmounted_synthetic_sibling(tmp_path):
    import shutil

    task = tmp_path / "task"
    shutil.copytree(ROOT / "tasks" / "t01", task)
    sibling = tmp_path / "outer-probe.txt"
    sibling.write_text("synthetic fixture", encoding="utf-8")
    assert sibling.is_file()
    (task / "tests" / "test_sample.py").write_text(
        "from pathlib import Path\n\n"
        "def test_normal_sandbox_mounts_only_the_candidate_inputs():\n"
        "    assert Path(__file__).is_file()\n"
        f"    assert not Path({str(sibling)!r}).exists()\n",
        encoding="utf-8",
    )
    result = runner.run_task(task)
    assert len(result) == 4
    assert all(item.status == "pass" and item.reason == "tests_passed" for item in result)

def test_runner_rejects_undeclared_mounts_before_any_process(tmp_path, monkeypatch):
    synthetic = tmp_path / "not-on-the-allowlist"
    synthetic.mkdir()
    monkeypatch.setattr(runner, "SYSTEM_MOUNTS", (*runner.SYSTEM_MOUNTS, str(synthetic)))
    fake_binary = tmp_path / "bwrap"
    fake_binary.touch()
    monkeypatch.setattr(runner, "BWRAP", fake_binary)

    def spawn_would_violate_policy(*args, **kwargs):
        pytest.fail("candidate or preflight spawned despite disallowed mount")

    monkeypatch.setattr(runner.subprocess, "run", spawn_would_violate_policy)
    assert runner._preflight(5) is False
    result = runner.run_task(ROOT / "tasks" / "t01")

    assert len(result) == 4
    assert all(item.status == "no_evaluable" and item.reason == "sandbox_policy_invalid" for item in result)


@pytest.mark.parametrize("code, reported", [(0, False), (1, True), (0, 0.0), (1, 1.0)])
def test_report_exitstatus_must_be_an_integer(code, reported):
    outcome = "failed" if code else "passed"
    record = {"exitstatus": reported, "seen": [["call", outcome]], "collect_errors": []}
    assert runner._classify(code, record) == ("no_evaluable", "invalid_report")


@pytest.mark.parametrize("raw", [
    b'{"exitstatus":1,"exitstatus":0,"seen":[["call","passed"]],"collect_errors":[]}',
    b"[" * 2000 + b"]" * 2000,
    b'{"exitstatus":0,"seen":[["call","passed"]],"collect_errors":[]}' + b" " * 131072,
])
def test_ambiguous_or_excessive_report_is_not_a_pass(tmp_path, raw):
    path = tmp_path / "report.json"
    path.write_bytes(raw)
    assert runner._classify(0, runner._read_report(path))[0] == "no_evaluable"
