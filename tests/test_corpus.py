"""Audit the original synthetic corpus with fixed expected verdicts."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.__main__ import check
from verifaudit.audit import audit_task

ROOT = Path(__file__).resolve().parents[1]
TASKS = ROOT / "tasks"
EXPECTED = json.loads((ROOT / "corpus" / "esperado.json").read_text(encoding="utf-8"))


def test_manifest_matches_corpus_layout():
    entries = {path.name for path in [*TASKS.glob("t0[2-9]_*"), *TASKS.glob("t1[012]_*")] if path.is_dir()}
    assert len(EXPECTED) == 11
    assert set(EXPECTED) == entries
    assert sum(result["status"] == "sana" for result in EXPECTED.values()) == 6
    assert sorted(
        finding["cause"]
        for result in EXPECTED.values()
        for finding in result["findings"]
    ) == [
        "revisar",
        "verificador_debil",
        "verificador_debil",
        "verificador_debil",
        "verificador_injusto",
        "verificador_injusto",
    ]


@pytest.mark.parametrize("task_id", EXPECTED)
def test_corpus_format(task_id):
    expected_mutants = 2 if task_id == "t12_labels_review" else 1
    assert check(TASKS / task_id) == (task_id, expected_mutants, 2)


def _host_blocks_bwrap(stderr):
    return (
        "No permissions to create" in stderr
        or ("namespace" in stderr and "Operation not permitted" in stderr)
        or "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted"
        in stderr.splitlines()
    )


def test_corpus_probe_distinguishes_host_restriction_from_unknown_error():
    assert _host_blocks_bwrap(
        "bwrap: loopback: Failed to create NETLINK_ROUTE socket: Operation not permitted\n"
    )
    assert not _host_blocks_bwrap("bwrap: unexpected failure: Operation not permitted")


@pytest.fixture(scope="module")
def sandbox_available():
    if sys.platform != "linux":
        pytest.skip("Bubblewrap requires Linux")
    binary = Path("/usr/bin/bwrap")
    if not binary.is_file():
        pytest.skip("Bubblewrap is not installed")

    # Independent probe: do not let a broken production preflight turn these
    # integration tests into skips. Unknown errors are failures, not skips.
    command = [str(binary), "--unshare-all", "--die-with-parent", "--clearenv", "--dev", "/dev"]
    for path in ("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache", "/etc/alternatives"):
        if Path(path).exists():
            command += ["--ro-bind", path, path]
    probe = subprocess.run(
        [*command, "--", "/usr/bin/true"],
        text=True,
        capture_output=True,
        timeout=5,
        check=False,
        env={**os.environ, "LC_ALL": "C"},
    )
    if probe.returncode != 0 and _host_blocks_bwrap(probe.stderr):
        pytest.skip(f"Host prohibits Bubblewrap namespaces: {probe.stderr.strip()}")
    assert probe.returncode == 0, probe.stderr
    inner = subprocess.run(
        [*command, "--setenv", "HOME", "/nonexistent",
         "--setenv", "PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1",
         "--", "/usr/bin/python3", "-m", "pytest", "--version"],
        text=True, capture_output=True, timeout=5, check=False,
        env={**os.environ, "LC_ALL": "C"},
    )
    if inner.returncode != 0 and "No module named pytest" in inner.stderr:
        pytest.skip("pytest no está disponible dentro de Bubblewrap para /usr/bin/python3")
    assert inner.returncode == 0, inner.stderr


@pytest.mark.parametrize("task_id", EXPECTED)
def test_corpus_audit_with_real_sandbox(task_id, sandbox_available):
    actual = audit_task(TASKS / task_id)
    assert {
        "status": actual.status,
        "findings": [
            {"cause": finding.cause, "category": finding.category, "name": finding.name}
            for finding in actual.findings
        ],
    } == EXPECTED[task_id], actual
