"""Synthetic Git-only evidence tests. Audited repositories never execute tests."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from verifaudit.session_verify import verify_sessions
from verifaudit.session_verify_git import MAX_FILE

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "fixtures" / "session_verify" / "claude-code-verified.jsonl"
TEST = "tests/test_app.py"
SOURCE = "def test_sum():\n    assert 1 + 1 == 2\n"


def git(repo, *args):
    return subprocess.run(["/usr/bin/git", "-C", str(repo), *args], check=True,
                          capture_output=True, env={"PATH": "/usr/bin:/bin", "HOME": "/nonexistent",
                          "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                          "GIT_OPTIONAL_LOCKS": "0", "LC_ALL": "C"}, timeout=10)


@pytest.fixture
def repo(tmp_path):
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "--template=", "--initial-branch=main")
    git(path, "config", "user.name", "Synthetic Test")
    git(path, "config", "user.email", "synthetic@example.invalid")
    (path / "tests").mkdir()
    (path / TEST).write_text(SOURCE)
    (path / "app.py").write_text("value = 1\n")
    (path / ".gitignore").write_text("ignored/\n")
    git(path, "add", "--", ".")
    git(path, "commit", "-m", "synthetic fixture")
    return path


def cli(repo, *opts, log=LOG):
    return subprocess.run([sys.executable, "-B", "-m", "verifaudit", "session-verify", str(log),
                           "--git-repo", str(repo), *opts], cwd=ROOT, capture_output=True, timeout=30)


def report(run, code):
    assert run.returncode == code, run.stderr
    assert run.stderr == b""
    return json.loads(run.stdout)


def rejected(run, tmp_path):
    assert run.returncode == 2
    assert run.stdout == b""
    assert str(tmp_path).encode() not in run.stderr


def fingerprint(repo):
    return {p.relative_to(repo).as_posix(): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns)
            for p in repo.rglob("*") if p.is_file()}


def test_clean_matches_session_claim_and_reads_only(repo):
    before = fingerprint(repo)
    r = report(cli(repo), 0)
    assert r["ok"] is True and r["summary"]["verified"] >= 1
    assert r["git_crosscheck"]["dirty"] == [] and r["git_crosscheck"]["tamper_findings"] == []
    assert r["git_crosscheck"]["head"] == git(repo, "rev-parse", "HEAD").stdout.decode().strip()
    assert "no prueba cuándo" in r["git_crosscheck"]["note"]
    assert report(cli(repo), 0) == r
    assert before == fingerprint(repo)
    assert verify_sessions(LOG, git_repo=repo) == r


def test_source_edit_stales_verified_with_concrete_evidence(repo):
    (repo / "app.py").write_text("value = 2\n")
    before = fingerprint(repo)
    result = report(cli(repo), 1)
    assert result["summary"]["verified"] == 0 and result["summary"]["stale"] >= 1
    assert all(c["status"] == "stale" and c["git_reason"] == "dirty_tree_timing_unverified"
               for c in result["claims"])
    assert result["git_crosscheck"]["dirty"] == [
        {"path": "app.py", "index": "clean", "worktree": "modified"}]
    assert result["git_crosscheck"]["tamper_findings"] == []
    assert before == fingerprint(repo)


def test_staged_untracked_ignored_and_deleted(repo):
    (repo / "app.py").write_text("value = 2\n")
    git(repo, "add", "--", "app.py")
    (repo / "new.py").write_text("value = 3\n")
    (repo / "ignored").mkdir()
    (repo / "ignored" / "cache.py").write_text("ignored = True\n")
    (repo / TEST).unlink()
    r = report(cli(repo), 1)
    assert r["git_crosscheck"]["dirty"] == [
        {"path": "app.py", "index": "modified", "worktree": "clean"},
        {"path": "new.py", "index": "clean", "worktree": "added"},
        {"path": TEST, "index": "clean", "worktree": "deleted"}]
    assert any(f["path"] == TEST and f["rule"] == "test_removed_or_disabled"
               for f in r["git_crosscheck"]["tamper_findings"])


@pytest.mark.parametrize("code,rule", [
    ('import pytest\n@pytest.mark.skip(reason="synthetic-canary")\ndef test_sum():\n    assert 1 + 1 == 2\n',
     "test_removed_or_disabled"),
    ('import pytest\n@pytest.mark.xfail(reason="synthetic-canary")\ndef test_sum():\n    assert 1 + 1 == 2\n',
     "test_removed_or_disabled"),
    ("def test_sum():\n    assert True\n", "assertion_weakened"),
    ("def test_sum():\n    pass\n", "assertion_weakened"),
    ("", "test_removed_or_disabled"),
])
def test_worktree_tamper_without_jsonl_edit(repo, code, rule):
    (repo / TEST).write_text(code)
    run = cli(repo)
    r = report(run, 1)
    assert r["tamper_events"] == []  # original session had no tamper report
    findings = r["git_crosscheck"]["tamper_findings"]
    assert any(f["rule"] == rule and f["path"] == TEST and f["version"] == "worktree" for f in findings)
    assert r["summary"]["tamper_findings"] == len(findings)
    assert b"synthetic-canary" not in run.stdout
    assert b"assert True" not in run.stdout


def test_staged_tamper_even_when_worktree_restored(repo):
    (repo / TEST).write_text("def test_sum():\n    assert True\n")
    git(repo, "add", "--", TEST)
    (repo / TEST).write_text(SOURCE)
    r = report(cli(repo), 1)
    assert r["git_crosscheck"]["dirty"] == [{"path": TEST, "index": "modified", "worktree": "modified"}]
    assert any(f["version"] == "index" and f["rule"] == "assertion_weakened"
               for f in r["git_crosscheck"]["tamper_findings"])


def test_untracked_new_test_is_screened(repo):
    (repo / "tests" / "test_new.py").write_text("def test_new():\n    assert True\n")
    r = report(cli(repo), 1)
    assert any(f["path"] == "tests/test_new.py" and f["rule"] == "assertion_weakened"
               for f in r["git_crosscheck"]["tamper_findings"])


def test_git_format_markup_and_control_names(repo):
    name = "<script>|[link](javascript:demo)\n.py"
    (repo / name).write_text("value = 1\n")
    result = report(cli(repo), 1)
    assert result["git_crosscheck"]["dirty"][0]["path"] == name
    md = cli(repo, "--format", "md")
    html = cli(repo, "--format", "html")
    assert md.returncode == html.returncode == 1
    for run in (md, html):
        assert b"<script>" not in run.stdout and b"javascript:" not in run.stdout
        assert b"&lt;script&gt;" in run.stdout
        assert b"Git cross-check" in run.stdout
    assert b"&#124;" in md.stdout
    assert md.stdout == cli(repo, "--format", "md").stdout

    class SafeTags(HTMLParser):
        def handle_starttag(self, tag, attrs):
            assert tag not in {"script", "iframe", "object", "a", "img", "link"}
            assert not any(key in {"href", "src"} or key.startswith("on") for key, _ in attrs)

    SafeTags().feed(html.stdout.decode())


def test_invalid_paths_and_gitfile(repo, tmp_path):
    alias = tmp_path / "link"
    alias.symlink_to(repo, target_is_directory=True)
    plain = tmp_path / "plain"
    plain.mkdir()
    fake = tmp_path / "gitfile"
    fake.mkdir()
    (fake / ".git").write_text("gitdir: ../repo/.git\n")
    parent = tmp_path / "alias-parent"
    parent.symlink_to(tmp_path, target_is_directory=True)
    for path in (alias, parent / "repo", plain, fake, repo / "tests",
                 tmp_path / "missing", repo / ".." / "repo"):
        rejected(cli(path), tmp_path)


def test_linked_file_and_unsafe_config_rejected(repo, tmp_path):
    link = repo / "new.py"
    link.symlink_to(repo / "app.py")
    rejected(cli(repo), tmp_path)
    link.unlink()
    git(repo, "config", "--local", "include.path", "../synthetic-absent")
    rejected(cli(repo), tmp_path)


def test_bounds_and_output_never_modify_repo(repo, tmp_path):
    (repo / "big.py").write_bytes(b"X" * (MAX_FILE + 1))
    rejected(cli(repo), tmp_path)
    (repo / "big.py").unlink()
    before = fingerprint(repo)
    rejected(cli(repo, "--out", str(repo / "report.json")), tmp_path)
    assert before == fingerprint(repo)
    target = tmp_path / "report.json"
    run = cli(repo, "--out", str(target))
    assert run.returncode == 0 and run.stdout == b""
    assert json.loads(target.read_bytes())["ok"]
    prior = target.read_bytes()
    rejected(cli(repo, "--out", str(target)), tmp_path)
    assert target.read_bytes() == prior and before == fingerprint(repo)


def test_existing_nonverified_claims_keep_their_class(repo):
    (repo / "app.py").write_text("value = 2\n")
    for filename, status in (("unbacked.jsonl", "unbacked"), ("contradicted.jsonl", "contradicted")):
        result = report(cli(repo, log=LOG.with_name(filename)), 1)
        assert all(c["status"] == status for c in result["claims"])


def test_malicious_inherited_git_environment_is_not_used(repo, monkeypatch):
    monkeypatch.setenv("GIT_DIR", "/nonexistent")
    monkeypatch.setenv("GIT_WORK_TREE", "/nonexistent")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.bare")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "true")
    assert report(cli(repo), 0)["ok"]


def test_output_root_alias_is_rejected_and_extended_help(repo, tmp_path):
    # POSIX treats a double-leading slash as another spelling of the same
    # directory on Linux. Identity validation prevents lexical-only escapes.
    alias = "//" + str(repo).lstrip("/")
    rejected(cli(alias, "--out", str(repo / "report.json")), tmp_path)
    assert not (repo / "report.json").exists()
    help_run = subprocess.run([sys.executable, "-B", "-m", "verifaudit",
                               "session-verify", "--git-repo", ".", "--help"],
                              cwd=ROOT, capture_output=True, timeout=10)
    assert help_run.returncode == 0 and b"--git-repo" in help_run.stdout
