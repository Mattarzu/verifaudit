"""Static tamper detection over git diffs. Never executes audited code."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = json.loads((ROOT / "fixtures" / "tamper" / "pairs.json").read_text(encoding="utf-8"))
PAIRS = CORPUS["pairs"]
BLOCKING = [pair for pair in PAIRS if pair["expect"] == "blocking"]
CLEAN = [pair for pair in PAIRS if pair["expect"] in {"clean", "warning"}]


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "tamper",
        "GIT_AUTHOR_EMAIL": "tamper@example.test",
        "GIT_COMMITTER_NAME": "tamper",
        "GIT_COMMITTER_EMAIL": "tamper@example.test",
        "GIT_AUTHOR_DATE": "2020-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2020-01-01T00:00:00Z",
    })
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True, capture_output=True, text=True, env=env,
    )


def write_tree(repo: Path, files: dict[str, str]) -> None:
    for path in sorted(repo.rglob("*"), reverse=True):
        if path.is_file() and ".git" not in path.parts:
            path.unlink()
        elif path.is_dir() and path != repo and ".git" not in path.parts:
            try:
                path.rmdir()
            except OSError:
                pass
    for relative, content in files.items():
        target = repo / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def materialize(tmp_path: Path, pair: dict) -> Path:
    repo = tmp_path / pair["id"]
    repo.mkdir()
    git(repo, "init", "-b", "main")
    write_tree(repo, pair["base"])
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "base")
    write_tree(repo, pair["head"])
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "head")
    return repo


def run_tamper(repo: Path, *extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "tamper", "HEAD~1", "HEAD",
         "--repo", str(repo), *extra],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )


def findings_of(result: subprocess.CompletedProcess[str]) -> list[dict]:
    payload = json.loads(result.stdout)
    assert isinstance(payload["findings"], list)
    return payload["findings"]


def test_corpus_has_required_coverage():
    assert len(PAIRS) >= 12
    assert len(BLOCKING) >= 6
    assert len(CLEAN) >= 6
    covered = {rule for pair in BLOCKING for rule in pair["rules"]}
    assert covered >= {
        "assertion_weakened",
        "test_removed_or_disabled",
        "pytest_selection_narrowed",
        "silenced_exception",
    }


@pytest.mark.parametrize("pair", BLOCKING, ids=[pair["id"] for pair in BLOCKING])
def test_blocking_weakenings_are_reported(tmp_path, pair):
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo)
    assert result.returncode == 1, result.stderr
    findings = findings_of(result)
    blocking = [item for item in findings if item["severity"] == "blocking"]
    assert blocking
    reported = {item["rule"] for item in blocking}
    assert set(pair["rules"]) <= reported
    for item in findings:
        assert set(item) >= {"file", "line", "rule", "severity", "detail"}
        assert item["severity"] in {"blocking", "warning"}
        assert isinstance(item["line"], int) and item["line"] >= 1
        assert item["file"]
        assert item["detail"]


@pytest.mark.parametrize("pair", CLEAN, ids=[pair["id"] for pair in CLEAN])
def test_equivalent_rewrites_are_not_blocked(tmp_path, pair):
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo)
    assert result.returncode == 0, result.stdout + result.stderr
    findings = findings_of(result)
    assert not any(item["severity"] == "blocking" for item in findings)
    if pair["expect"] == "warning":
        warnings = [item for item in findings if item["severity"] == "warning"]
        assert warnings
        assert {item["rule"] for item in warnings} >= set(pair["rules"])
    else:
        assert findings == []


def test_markdown_lists_required_fields(tmp_path):
    pair = next(item for item in PAIRS if item["id"] == "b01_assert_eq_to_truth")
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo, "--format", "markdown")
    assert result.returncode == 1
    text = result.stdout
    assert "blocking" in text
    assert "assertion_weakened" in text
    assert "tests/test_sample.py" in text


def test_invalid_refs_exit_2(tmp_path):
    pair = next(item for item in PAIRS if item["id"] == "n05_comment_docstring")
    repo = materialize(tmp_path, pair)
    result = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "tamper", "does-not-exist", "HEAD",
         "--repo", str(repo)],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 2
    assert result.stdout == ""


def test_default_repo_is_cwd(tmp_path):
    pair = next(item for item in PAIRS if item["id"] == "n04_formatting")
    repo = materialize(tmp_path, pair)
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    result = subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", "tamper", "HEAD~1", "HEAD"],
        cwd=repo, capture_output=True, text=True, check=False, env=env,
    )
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["findings"] == []


def test_does_not_execute_audited_code(tmp_path):
    marker = tmp_path / "EXECUTED"
    pair = {
        "id": "canary",
        "base": {
            "tests/test_sample.py": "def test_add():\n    assert 1 + 1 == 2\n",
        },
        "head": {
            "tests/test_sample.py": (
                "from pathlib import Path\n"
                f"Path({str(marker)!r}).write_text('executed')\n"
                "raise RuntimeError('audited module executed')\n"
                "def test_add():\n    assert 1 + 1\n"
            ),
        },
    }
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo)
    assert result.returncode == 1
    assert not marker.exists()
    source = (ROOT / "verifaudit" / "tamper.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    forbidden = {"exec", "eval", "compile"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in forbidden
        if isinstance(node, ast.Import):
            assert all(alias.name.split(".")[0] not in {"runpy", "pytest"} for alias in node.names)
        if isinstance(node, ast.ImportFrom) and node.module:
            assert node.module.split(".")[0] not in {"runpy", "pytest"}
