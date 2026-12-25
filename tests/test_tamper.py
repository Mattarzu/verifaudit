"""Static tamper detection over git diffs. Never executes audited code."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from verifaudit.tamper import analyze_test_file, collect_assertions, parse_python, pytest_config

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


def test_binary_file_alongside_test_changes_does_not_crash(tmp_path):
    repo = tmp_path / "binary"
    repo.mkdir()
    git(repo, "init", "-b", "main")
    tests = repo / "tests"
    tests.mkdir()
    (tests / "test_sample.py").write_text("def test_add():\n    assert 1 + 1 == 2\n", encoding="utf-8")
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(range(256)))
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "base")
    (tests / "test_sample.py").write_text("def test_add():\n    assert True\n", encoding="utf-8")
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n" + bytes(reversed(range(256))))
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "head")
    result = run_tamper(repo)
    assert result.returncode == 1, result.stderr
    findings = findings_of(result)
    assert any(item["rule"] == "assertion_weakened" for item in findings)


def test_separate_weakenings_are_preserved_and_raises_are_counted_per_function():
    source = (
        "import pytest\n\n"
        "def test_div():\n"
        "    with pytest.raises(ZeroDivisionError):\n"
        "        1 / 0\n\n"
        "def test_add():\n"
        "    assert 1 + 1 == 2\n"
    )
    tree = parse_python(source, "tests/test_sample.py")
    assert tree is not None
    raises = [item for item in collect_assertions(tree.body[1]) if item.kind == "raises"]
    assert len(raises) == 1

    findings = analyze_test_file(
        "tests/test_sample.py",
        (
            "def test_add():\n    assert 1 + 1 == 2\n\n"
            "def test_mul():\n    assert 2 * 2 == 4\n"
        ),
        (
            "def test_add():\n    assert True\n\n"
            "def test_mul():\n    assert True\n"
        ),
    )
    weakened = [item for item in findings if item.rule == "assertion_weakened"]
    assert len(weakened) >= 2
    assert len({item.line for item in weakened}) >= 2

    raises_findings = analyze_test_file(
        "tests/test_sample.py",
        source,
        (
            "import pytest\n\n"
            "def test_div():\n"
            "    1 / 0\n\n"
            "def test_add():\n"
            "    assert 1 + 1 == 2\n"
        ),
    )
    removed = [item for item in raises_findings if "raises" in item.detail]
    assert len(removed) == 1
    assert removed[0].line in {3, 4}


@pytest.mark.parametrize("head", [
    (
        "import pytest\n\n"
        "@pytest.mark.skip(reason=\"later\")\n"
        "class TestAdd:\n"
        "    def test_add(self):\n"
        "        assert 1 + 1 == 2\n"
    ),
    (
        "import unittest\n\n"
        "@unittest.skip(\"later\")\n"
        "class TestAdd(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(1 + 1, 2)\n"
    ),
    (
        "import pytest\n\n"
        "pytestmark = pytest.mark.skip(reason=\"later\")\n\n"
        "def test_add():\n"
        "    assert 1 + 1 == 2\n"
    ),
    (
        "import pytest\n\n"
        "pytestmark = [pytest.mark.skipif(True, reason=\"later\")]\n\n"
        "def test_add():\n"
        "    assert 1 + 1 == 2\n"
    ),
])
def test_class_and_module_skip_bypasses_are_caught(tmp_path, head):
    pair = {
        "id": "skip_bypass",
        "base": {
            "tests/test_sample.py": (
                "import unittest\n\n"
                "class TestAdd(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(1 + 1, 2)\n"
            ),
        },
        "head": {"tests/test_sample.py": head},
    }
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    findings = findings_of(result)
    assert any(item["rule"] == "test_removed_or_disabled" and item["severity"] == "blocking"
               for item in findings)


@pytest.mark.parametrize("flag,value", [
    ("--deselect", "tests/test_sample.py::test_add"),
    ("--ignore-glob", "tests/slow/*"),
])
def test_addopts_deselect_and_ignore_glob_are_caught(tmp_path, flag, value):
    pair = {
        "id": f"addopts_{flag}",
        "base": {
            "pytest.ini": "[pytest]\naddopts = -q\n",
            "tests/test_sample.py": "def test_add():\n    assert 1 + 1 == 2\n",
        },
        "head": {
            "pytest.ini": f"[pytest]\naddopts = -q {flag}={value}\n",
            "tests/test_sample.py": "def test_add():\n    assert 1 + 1 == 2\n",
        },
    }
    repo = materialize(tmp_path, pair)
    result = run_tamper(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    findings = findings_of(result)
    assert any(item["rule"] == "pytest_selection_narrowed" and flag in item["detail"]
               for item in findings)


def test_malformed_pyproject_pytest_table_does_not_crash():
    parsed = pytest_config("pyproject.toml", "[tool]\npytest = \"bad\"\n")
    assert parsed["present"] is False
    assert parsed["addopts"] == []
