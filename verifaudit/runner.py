"""Run a synthetic verifier candidate inside a fail-closed local bubblewrap."""
from __future__ import annotations

from dataclasses import asdict, dataclass
import math
import os
from pathlib import Path
import shutil
import subprocess
import stat
import tempfile

from verifaudit.__main__ import FormatError, check, equivalent_mutants, task_manifest
from verifaudit.receipt_io import parse_json

BWRAP = Path("/usr/bin/bwrap")
PYTHON = "/usr/bin/python3"
DEFAULT_TIMEOUT = 15.0
MAX_REPORT_BYTES = 128 * 1024
# System libraries only. No host home, source-task tree, environment, or network.
SYSTEM_MOUNTS = ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives")
# Keep the trust boundary independent of the caller's mount configuration.
_SYSTEM_MOUNT_ALLOWLIST = (
    "/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives",
)
PLUGIN = r'''
import json
from pathlib import Path
_seen = []
_collect_errors = []
def pytest_collectreport(report):
    if report.failed or report.skipped:
        _collect_errors.append(report.outcome)
def pytest_runtest_logreport(report):
    _seen.append((report.when, report.outcome))
def pytest_sessionfinish(session, exitstatus):
    target = Path("/results/report.json")
    target.write_text(json.dumps({"exitstatus": int(exitstatus), "seen": _seen, "collect_errors": _collect_errors}))
'''


@dataclass(frozen=True)
class CandidateResult:
    category: str
    name: str
    status: str
    reason: str
    declared_equivalent: bool = False

    def to_dict(self) -> dict:
        data = asdict(self)
        if not self.declared_equivalent:
            del data["declared_equivalent"]
        return data


def sandbox_args(work: Path, results: Path, plugin: Path, tests: Path) -> list[str]:
    args = [str(BWRAP), "--unshare-all", "--die-with-parent", "--new-session",
            "--clearenv", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--dir", "/work", "--dir", "/results", "--dir", "/plugin"]
    for source in SYSTEM_MOUNTS:
        if Path(source).exists():
            args.extend(["--ro-bind", source, source])
    args.extend(["--bind", str(work), "/work", "--ro-bind", str(tests), "/work/tests", "--bind", str(results), "/results",
                 "--ro-bind", str(plugin), "/plugin/verifaudit_plugin.py",
                 "--chdir", "/work", "--setenv", "PATH", "/usr/bin:/bin",
                 "--setenv", "HOME", "/nonexistent", "--setenv", "PYTHONPATH", "/plugin",
                 "--setenv", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1",
                 "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
                 PYTHON, "-m", "pytest", "-q", "-p", "verifaudit_plugin",
                 "-p", "no:cacheprovider", "tests"])
    return args


def _read_report(path: Path) -> object:
    """Read bounded, unambiguous JSON from the candidate's result directory."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return None
            content = stream.read(MAX_REPORT_BYTES + 1)
        return parse_json(content) if len(content) <= MAX_REPORT_BYTES else None
    except (OSError, ValueError):
        return None


def _classify(exitcode: int, record: object) -> tuple[str, str]:
    if not isinstance(record, dict) or set(record) != {"exitstatus", "seen", "collect_errors"}:
        return "no_evaluable", "missing_report"
    if record["collect_errors"] != []:
        return "no_evaluable", "collection_error"
    seen = record["seen"]
    if (type(exitcode) is not int or type(record["exitstatus"]) is not int
            or record["exitstatus"] != exitcode or not isinstance(seen, list)):
        return "no_evaluable", "invalid_report"
    if any(not isinstance(x, list) or len(x) != 2 or
           x[0] not in ("setup", "call", "teardown") or
           x[1] not in ("passed", "failed", "skipped") for x in seen):
        return "no_evaluable", "invalid_report"
    if any(when != "call" and outcome != "passed" for when, outcome in seen):
        return "no_evaluable", "setup_or_teardown"
    if any(outcome == "skipped" for _, outcome in seen):
        return "no_evaluable", "skipped"
    calls = [outcome for when, outcome in seen if when == "call"]
    if not calls:
        return "no_evaluable", "no_tests_or_collection"
    if exitcode == 0 and all(outcome == "passed" for outcome in calls):
        return "pass", "tests_passed"
    if exitcode == 1 and any(outcome == "failed" for outcome in calls):
        return "fail", "test_assertion"
    return "no_evaluable", "pytest_error"


def _preflight(timeout: float) -> bool:
    if SYSTEM_MOUNTS != _SYSTEM_MOUNT_ALLOWLIST or not BWRAP.is_file():
        return False
    # Namespace setup alone is insufficient: the exact interpreter used
    # for candidates must be able to start pytest inside the same mounts.
    command = [str(BWRAP), "--unshare-all", "--die-with-parent", "--clearenv", "--dev", "/dev"]
    for source in SYSTEM_MOUNTS:
        if Path(source).exists():
            command.extend(["--ro-bind", source, source])
    command.extend(["--setenv", "HOME", "/nonexistent",
                    "--setenv", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1",
                    "--", PYTHON, "-m", "pytest", "--version"])
    try:
        check_run = subprocess.run(command, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   timeout=min(timeout, 5), check=False)
        return check_run.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def validate_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 300:
        raise FormatError("timeout debe estar entre 0 y 300 segundos")


def run_task(task: Path, timeout: float = DEFAULT_TIMEOUT) -> list[CandidateResult]:
    validate_timeout(timeout)
    check(task)
    root = task.absolute()
    declared = equivalent_mutants(task_manifest(root), root / "mutantes")

    def result(category: str, name: str, status: str, reason: str) -> CandidateResult:
        return CandidateResult(category, name, status, reason, category == "mutantes" and name in declared)

    candidates = [("referencia", "referencia", root / "referencia")]
    for category in ("mutantes", "alternativas"):
        candidates.extend((category, path.name, path) for path in sorted((root / category).iterdir()))
    if SYSTEM_MOUNTS != _SYSTEM_MOUNT_ALLOWLIST:
        return [result(category, name, "no_evaluable", "sandbox_policy_invalid")
                for category, name, _ in candidates]
    if not _preflight(timeout):
        return [result(category, name, "no_evaluable", "sandbox_unavailable")
                for category, name, _ in candidates]
    out = []
    for category, name, candidate in candidates:
        with tempfile.TemporaryDirectory(prefix="verifaudit-") as tmp:
            base = Path(tmp)
            work, results = base / "work", base / "results"
            shutil.copytree(root / "base", work)
            shutil.copytree(candidate, work, dirs_exist_ok=True)
            tests = base / "tests"
            shutil.copytree(root / "tests", tests)
            test_mount = work / "tests"
            if test_mount.exists():
                # Do not allow a candidate to replace the verifier directory.
                out.append(result(category, name, "no_evaluable", "reserved_test_path"))
                continue
            test_mount.mkdir()
            results.mkdir()
            plugin = base / "plugin.py"
            plugin.write_text(PLUGIN, encoding="utf-8")
            try:
                completed = subprocess.run(sandbox_args(work, results, plugin, tests), stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           timeout=timeout, check=False)
                status, reason = _classify(completed.returncode, _read_report(results / "report.json"))
            except subprocess.TimeoutExpired:
                status, reason = "no_evaluable", "timeout"
            except OSError:
                status, reason = "no_evaluable", "sandbox_error"
        out.append(result(category, name, status, reason))
    return out
