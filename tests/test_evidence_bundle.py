"""Only frozen synthetic fixtures; no runtime/gateway code is called."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import socket
import subprocess

import pytest

from verifaudit.evidence_bundle.__main__ import main
from verifaudit.evidence_bundle.core import json_bytes

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "evidence_bundle"


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def blocked(*_args, **_kwargs):
        raise AssertionError("network or process creation attempted")

    import os
    for module, names in [
        (socket, ("socket", "create_connection", "getaddrinfo")),
        (subprocess, ("Popen", "run")),
        (os, ("system", "posix_spawn", "posix_spawnp", "fork")),
    ]:
        for name in names:
            monkeypatch.setattr(module, name, blocked)


def assemble(tmp, capsys, source=None, destination=None):
    src = source or FIXTURE / "control"
    out = destination or tmp / "bundle"
    rc = main(["assemble", "--source", str(src), "--out", str(out),
               "--policy", str(FIXTURE / "policy.json")])
    return rc, json.loads(capsys.readouterr().out), out


def verify(path, capsys, anchor=True):
    args = ["verify", "--bundle", str(path), "--policy", str(FIXTURE / "policy.json")]
    if anchor is not None:
        args += ["--expect-manifest",
                 (FIXTURE / "expected-manifest.sha256").read_text().strip()
                 if anchor is True else anchor]
    rc = main(args)
    capture = capsys.readouterr()
    assert capture.err == ""
    return rc, capture.out, json.loads(capture.out)


def rewrite(path, edit):
    record = json.loads(path.read_bytes())
    edit(record)
    path.write_bytes(json_bytes(record))


def new_source(tmp_path):
    return shutil.copytree(FIXTURE / "control", tmp_path / "input")


def repin(bundle):
    return sha256((bundle / "manifest.json").read_bytes()).hexdigest()


def test_anchored_pass_is_reproducible(tmp_path, capsys):
    flipped = tmp_path / "flipped"
    (flipped / "artifacts").mkdir(parents=True)
    for fname in ["redwatch.json", "agentscan.json"]:
        shutil.copyfile(FIXTURE / "control" / "artifacts" / fname, flipped / "artifacts" / fname)
    code, report, first = assemble(tmp_path, capsys)
    assert code == 0 and report["status"] == "ASSEMBLED"
    code, report, second = assemble(tmp_path, capsys, flipped, tmp_path / "second")
    assert code == 0 and report["manifest_sha256"] == repin(first) == repin(second)
    assert (first / "manifest.json").read_bytes() == (second / "manifest.json").read_bytes()
    assert verify(first, capsys) == verify(second, capsys)
    exit_code, _, result = verify(first, capsys)
    assert exit_code == 0 and result["status"] == "PASS"
    assert result["summary"] == "Sin hallazgos en el fixture y alcance declarado"


def test_never_replace_existing_destination(tmp_path, capsys):
    dest = tmp_path / "bundle"
    dest.mkdir()
    ino = dest.stat().st_ino
    assert assemble(tmp_path, capsys, destination=dest)[0] == 2
    assert dest.stat().st_ino == ino and not list(dest.iterdir())
    assert list(tmp_path.iterdir()) == [dest]


@pytest.mark.parametrize("name", ["agentscan.json", "redwatch.json"])
@pytest.mark.parametrize("change", ["remove", "tamper", "symlink", "hardlink", "fifo"])
def test_invalid_file_layout(tmp_path, capsys, name, change):
    import os

    _, _, bundle = assemble(tmp_path, capsys)
    artifact = bundle / "artifacts" / name
    outside = tmp_path / "outside"
    outside.write_bytes(artifact.read_bytes())
    if change == "tamper":
        artifact.write_bytes(artifact.read_bytes() + b" ")
    else:
        artifact.unlink()
        if change == "symlink":
            artifact.symlink_to(outside)
        if change == "hardlink":
            artifact.hardlink_to(outside)
        if change == "fifo":
            os.mkfifo(artifact)
    assert verify(bundle, capsys)[0] == 2


@pytest.mark.parametrize("extra", ["ignored.json", "artifacts/ignored.json"])
def test_extra_file(tmp_path, capsys, extra):
    _, _, bundle = assemble(tmp_path, capsys)
    (bundle / extra).touch()
    assert verify(bundle, capsys)[0] == 2


@pytest.mark.parametrize(("prefix", "reason"), [
    (b'{"schema":"wrong",', "duplicate_key"),
    (b'{"bad":NaN,', "invalid_json"),
    (b'{"bad":1e9999,', "invalid_json"),
    (b'{"bad":"\xff",', "invalid_json"),
])
def test_strict_json(tmp_path, capsys, prefix, reason):
    raw = new_source(tmp_path)
    path = raw / "artifacts/agentscan.json"
    path.write_bytes(prefix + path.read_bytes()[1:])
    rc, info, bundle = assemble(tmp_path, capsys, source=raw)
    assert (rc, info["status"], info["reason"]) == (2, "INVALID", reason)
    assert not bundle.exists()


@pytest.mark.parametrize("name,status", [
    ("loaded_only", "INCONCLUSIVE"), ("unknown_scan", "INCONCLUSIVE"),
    ("unknown_scan_empty_findings", "INCONCLUSIVE"),
    ("missing_rule", "INCONCLUSIVE"), ("unknown_runtime", "INCONCLUSIVE"),
    ("partial_runtime", "INCONCLUSIVE"), ("different_window", "INCONCLUSIVE"),
    ("positive_in_partial", "FAIL"), ("positive_static_unknown_runtime", "FAIL"),
    ("missing_family", "INVALID"), ("duplicate_family", "INVALID"),
    ("changed_subject", "INVALID"), ("unknown_revision", "INVALID"),
])
def test_gate_matrix(tmp_path, capsys, name, status):
    source = new_source(tmp_path)
    left = source / "artifacts/agentscan.json"
    right = source / "artifacts/redwatch.json"

    def update(agent):
        patches = {"loaded_only": {"scan_state": "loaded_only", "executed_rule_ids": []},
                   "unknown_scan": {"scan_state": "UNKNOWN", "findings": None},
                   "unknown_scan_empty_findings": {"scan_state": "UNKNOWN", "findings": []},
                   "missing_rule": {"executed_rule_ids": []},
                   "positive_static_unknown_runtime": {"findings": [
                       {"code": "fixture.alert", "severity": "high"}]},
                   "changed_subject": {"subject": agent["subject"] | {"change_id": "other"}},
                   "unknown_revision": {"revision": "0" * 40}}
        agent.update(patches.get(name, {}))
        return agent

    def update_runtime(runtime):
        by_name = {entry["family"]: entry for entry in runtime["families"]}
        if name in {"unknown_runtime", "partial_runtime", "positive_static_unknown_runtime",
                    "positive_in_partial"}:
            by_name["execution"].update(coverage="partial" if "partial" in name else "unknown",
                                        outcome="not_evaluable", causes=["events_lost"])
        if name == "positive_in_partial":
            by_name["execution"].update(outcome="findings_present",
                                        findings=["unexpected_execution"])
        if name == "different_window":
            runtime["window"]["end_ms"] += 1
        if name == "missing_family":
            runtime["families"].pop()
        if name == "duplicate_family":
            runtime["families"].append(runtime["families"][0])

    rewrite(left, update)
    rewrite(right, update_runtime)
    rc, data, bundle = assemble(tmp_path, capsys, source=source)
    if status == "INVALID":
        assert rc == 2 and data["status"] == status
        assert not bundle.exists()
        return
    assert rc == 0
    assert verify(bundle, capsys)[0] == 2  # A self-generated manifest is not an external pin.
    rc, _, info = verify(bundle, capsys, repin(bundle))
    assert (rc, info["status"]) == (1 if status == "FAIL" else 3, status)
    if status == "FAIL":
        assert info["findings"] and info["gaps"]
    if name in {"unknown_scan", "unknown_scan_empty_findings"}:
        assert info["gaps"] == ["agentscan_evidence_incomplete"]
        assert info["findings"] == []


def test_external_pin_rejects_a_different_valid_bundle(tmp_path, capsys):
    rc, first_info, first = assemble(tmp_path, capsys)
    assert (rc, first_info["status"]) == (0, "ASSEMBLED")
    original_pin = (FIXTURE / "expected-manifest.sha256").read_text().strip()
    assert original_pin == repin(first) == first_info["manifest_sha256"]

    source = new_source(tmp_path)
    for name in ("agentscan.json", "redwatch.json"):
        path = source / "artifacts" / name
        original = path.read_bytes()
        alternate = json.dumps(json.loads(original), indent=2).encode("utf-8") + b"\n"
        assert alternate != original
        assert json.loads(alternate) == json.loads(original)
        path.write_bytes(alternate)

    rc, second_info, second = assemble(tmp_path, capsys, source=source,
                                      destination=tmp_path / "other-bundle")
    assert (rc, second_info["status"]) == (0, "ASSEMBLED")
    second_pin = repin(second)
    assert second_info["manifest_sha256"] == second_pin != original_pin

    def artifact_hashes(bundle):
        data = json.loads((bundle / "manifest.json").read_bytes())
        return {row["path"]: row["sha256"] for row in data["artifacts"]}

    first_hashes, second_hashes = artifact_hashes(first), artifact_hashes(second)
    assert first_hashes.keys() == second_hashes.keys() == {
        "artifacts/agentscan.json", "artifacts/redwatch.json",
    }
    for name in first_hashes:
        assert first_hashes[name] == sha256((first / name).read_bytes()).hexdigest()
        assert second_hashes[name] == sha256((second / name).read_bytes()).hexdigest()
        assert first_hashes[name] != second_hashes[name]

    for bundle, own_pin in ((first, original_pin), (second, second_pin)):
        rc, _, info = verify(bundle, capsys, own_pin)
        assert (rc, info["status"]) == (0, "PASS")

    rc, _, info = verify(second, capsys, original_pin)
    assert (rc, info["status"], info["reason"]) == (2, "INVALID", "anchor_mismatch")


def test_missing_anchor_no_pass(tmp_path, capsys):
    _, _, bundle = assemble(tmp_path, capsys)
    rc, _, result = verify(bundle, capsys, None)
    assert rc == 3 and result["gaps"] == ["missing_manifest_anchor"]


def test_crossed_subject_with_new_pin_is_invalid(tmp_path, capsys):
    _, _, bundle = assemble(tmp_path, capsys)
    left = bundle / "artifacts/agentscan.json"
    rewrite(left, lambda data: data["subject"].update(change_id="other"))
    def rehash(doc):
        row = doc["artifacts"][0]
        row.update(bytes=left.stat().st_size, sha256=sha256(left.read_bytes()).hexdigest())
    rewrite(bundle / "manifest.json", rehash)
    assert verify(bundle, capsys, repin(bundle))[0] == 2


def test_file_size_and_missing_command(tmp_path, capsys):
    source = new_source(tmp_path)
    (source / "artifacts/agentscan.json").write_bytes(b" " * 65537)
    assert assemble(tmp_path, capsys, source=source)[0] == 2
    assert main([]) == 2
