"""Deterministic manifests, offline verify, and tamper detection."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

from verifaudit.manifest import (
    MANIFEST_SCHEMA,
    VERIFY_SCHEMA,
    build_manifest,
    canonical_bytes,
    load_manifest,
    parse_fecha,
    parse_seed,
    safe_relative_path,
    sha256_hex,
    verify_bundle,
    write_manifest,
)
from verifaudit.__main__ import FormatError, main

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "manifest_sample"


def cli(*args, cwd=ROOT):
    return subprocess.run(
        [sys.executable, "-B", "-m", "verifaudit", *args],
        cwd=cwd, capture_output=True, check=False, timeout=15,
    )


def copy_bundle(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    for name in ("informe.json", "informe.md"):
        (bundle / name).write_bytes((FIXTURE / name).read_bytes())
    nested = bundle / "nested"
    nested.mkdir()
    (nested / "nota.txt").write_text("evidencia\n", encoding="utf-8")
    return bundle


def seal(bundle: Path, fecha="2026-12-25", seed="demo") -> Path:
    manifest = bundle / "manifest.json"
    write_manifest(bundle, manifest, fecha=fecha, seed=seed)
    return manifest


class _HtmlGuard(HTMLParser):
    def handle_starttag(self, tag, attrs):
        assert tag not in {"script", "iframe", "object", "a", "img", "link"}
        assert not any(key in {"href", "src"} or key.startswith("on") for key, _ in attrs)


def test_safe_relative_path_rejects_traversal_and_absolute():
    assert safe_relative_path("nested/nota.txt") == "nested/nota.txt"
    for value in ("../x", "/abs", "a/../b", "a\\b", "", "a//b", "./x", "a/./b"):
        with pytest.raises(FormatError):
            safe_relative_path(value)


def test_fecha_and_seed_are_pinned_not_sampled():
    assert parse_fecha(None) is None
    assert parse_fecha("2026-12-25") == "2026-12-25"
    assert parse_fecha("2026-12-25T00:00:00Z") == "2026-12-25T00:00:00Z"
    assert parse_seed(None) is None
    assert parse_seed("demo") == "demo"
    for value in ("25-12-2026", "2026-13-01", "2026-12-25T00:00:00", "now"):
        with pytest.raises(FormatError):
            parse_fecha(value)
    for value in ("", "has space", "../x"):
        with pytest.raises(FormatError):
            parse_seed(value)


def test_manifest_bytes_are_canonical_and_omit_unpinned_clock(tmp_path):
    bundle = copy_bundle(tmp_path)
    first = canonical_bytes(build_manifest(bundle))
    second = canonical_bytes(build_manifest(bundle))
    assert first == second
    payload = json.loads(first)
    assert payload["schema"] == MANIFEST_SCHEMA
    assert payload["algorithm"] == "sha256"
    assert payload["version"] == 1
    assert "fecha" not in payload and "seed" not in payload
    assert [row["path"] for row in payload["files"]] == [
        "informe.json", "informe.md", "nested/nota.txt",
    ]
    for row in payload["files"]:
        data = (bundle / row["path"]).read_bytes()
        assert row["bytes"] == len(data)
        assert row["sha256"] == hashlib.sha256(data).hexdigest()
    pinned = canonical_bytes(build_manifest(bundle, fecha="2026-12-25", seed="demo"))
    again = canonical_bytes(build_manifest(bundle, fecha="2026-12-25", seed="demo"))
    assert pinned == again
    assert json.loads(pinned)["fecha"] == "2026-12-25"
    assert json.loads(pinned)["seed"] == "demo"


def test_creation_order_does_not_change_manifest_bytes(tmp_path):
    left, right = tmp_path / "left", tmp_path / "right"
    left.mkdir()
    right.mkdir()
    names = ["z.txt", "a.txt", "m.txt"]
    for name in names:
        (left / name).write_text(name, encoding="utf-8")
    for name in reversed(names):
        (right / name).write_text(name, encoding="utf-8")
    assert canonical_bytes(build_manifest(left)) == canonical_bytes(build_manifest(right))


def test_verify_clean_bundle(tmp_path):
    bundle = copy_bundle(tmp_path)
    manifest = seal(bundle)
    result = verify_bundle(bundle)
    assert result["ok"] is True
    assert result["status"] == "valid"
    assert result["schema"] == VERIFY_SCHEMA
    assert result["counts"] == {
        "altered": 0, "files": 3, "matched": 3, "missing": 0, "unexpected": 0,
    }
    assert result["findings"] == []
    assert result["manifest_sha256"] == sha256_hex(manifest.read_bytes())
    loaded, raw = load_manifest(manifest)
    assert raw == canonical_bytes(loaded)


def test_one_byte_tamper_is_altered(tmp_path):
    bundle = copy_bundle(tmp_path)
    seal(bundle)
    target = bundle / "informe.json"
    data = bytearray(target.read_bytes())
    data[0] ^= 0x01
    target.write_bytes(bytes(data))
    result = verify_bundle(bundle)
    assert result["ok"] is False and result["status"] == "tampered"
    assert result["counts"]["altered"] == 1
    assert result["findings"][0]["kind"] == "altered"
    assert result["findings"][0]["path"] == "informe.json"


def test_missing_and_unexpected_files(tmp_path):
    bundle = copy_bundle(tmp_path)
    seal(bundle)
    (bundle / "informe.md").unlink()
    (bundle / "extra.txt").write_text("extra\n", encoding="utf-8")
    result = verify_bundle(bundle)
    kinds = [(row["kind"], row["path"]) for row in result["findings"]]
    assert kinds == [("missing", "informe.md"), ("unexpected", "extra.txt")]
    assert result["counts"]["missing"] == 1
    assert result["counts"]["unexpected"] == 1


def test_cli_roundtrip_and_exit_codes(tmp_path):
    bundle = copy_bundle(tmp_path)
    generated = cli("manifest", str(bundle), "--out", str(bundle / "manifest.json"),
                    "--fecha", "2026-12-25", "--seed", "demo")
    assert generated.returncode == 0 and generated.stderr == b""
    assert generated.stdout == (bundle / "manifest.json").read_bytes()
    clean = cli("verify", str(bundle), "--format", "json")
    assert clean.returncode == 0 and clean.stderr == b""
    report = json.loads(clean.stdout)
    assert report["ok"] is True and report["status"] == "valid"
    target = bundle / "nested" / "nota.txt"
    target.write_bytes(target.read_bytes() + b"x")
    tampered = cli("verify", str(bundle))
    assert tampered.returncode == 1
    assert json.loads(tampered.stdout)["counts"]["altered"] == 1


def test_cli_determinism_across_hosts_and_formats(tmp_path):
    first = copy_bundle(tmp_path / "one")
    second = copy_bundle(tmp_path / "two")
    for bundle in (first, second):
        sealed = cli("manifest", str(bundle), "--out", str(bundle / "manifest.json"),
                     "--fecha", "2026-12-25", "--seed", "demo")
        assert sealed.returncode == 0
    assert (first / "manifest.json").read_bytes() == (second / "manifest.json").read_bytes()
    for fmt in ("json", "md", "html"):
        a = cli("verify", str(first), "--format", fmt)
        b = cli("verify", str(second), "--format", fmt)
        c = cli("verify", str(first), "--format", fmt)
        assert a.returncode == b.returncode == c.returncode == 0
        assert a.stdout == b.stdout == c.stdout
        assert a.stderr == b.stderr == b""
        assert str(tmp_path).encode() not in a.stdout
        if fmt == "html":
            _HtmlGuard().feed(a.stdout.decode())
            assert b"<script" not in a.stdout.lower()
            assert b"javascript:" not in a.stdout
            assert b"https://" not in a.stdout and b"http://" not in a.stdout
        if fmt == "md":
            assert a.stdout.startswith(b"# verifaudit verify\n")
            assert b"Sin hallazgos." in a.stdout


def test_cli_missing_extra_and_help(tmp_path):
    bundle = copy_bundle(tmp_path)
    assert cli("manifest", str(bundle), "--out", str(bundle / "manifest.json")).returncode == 0
    (bundle / "informe.md").unlink()
    missing = cli("verify", str(bundle), "--format", "md")
    assert missing.returncode == 1
    assert b"missing" in missing.stdout
    (bundle / "informe.md").write_bytes((FIXTURE / "informe.md").read_bytes())
    (bundle / "extra.bin").write_bytes(b"extra")
    extra = cli("verify", str(bundle))
    assert extra.returncode == 1
    assert json.loads(extra.stdout)["findings"][0]["kind"] == "unexpected"
    help_manifest = cli("manifest", "--help")
    help_verify = cli("verify", "--help")
    assert help_manifest.returncode == 0 and b"--fecha" in help_manifest.stdout
    assert help_verify.returncode == 0 and b"--format {json,md,html}" in help_verify.stdout


@pytest.mark.parametrize("kind", ["symlink", "ancestor", "file_symlink", "traversal", "missing"])
def test_cli_rejects_symlink_and_traversal(tmp_path, kind):
    bundle = copy_bundle(tmp_path)
    seal(bundle)
    if kind == "symlink":
        path = tmp_path / "link"
        path.symlink_to(bundle, target_is_directory=True)
    elif kind == "ancestor":
        alias = tmp_path / "alias"
        alias.symlink_to(tmp_path, target_is_directory=True)
        path = alias / "bundle"
    elif kind == "file_symlink":
        outside = tmp_path / "outside.txt"
        outside.write_text("fuera\n", encoding="utf-8")
        (bundle / "escape.txt").symlink_to(outside)
        path = bundle
    elif kind == "traversal":
        path = bundle / ".." / "bundle"
    else:
        path = tmp_path / "absent"
    result = cli("verify", str(path))
    assert result.returncode == 2
    assert result.stdout == b""
    assert result.stderr.startswith(b"Error de formato: ")
    generated = cli("manifest", str(path))
    assert generated.returncode == 2 and generated.stdout == b""


def test_manifest_path_traversal_and_invalid_hash_are_input_errors(tmp_path):
    bundle = copy_bundle(tmp_path)
    manifest = seal(bundle)
    payload = json.loads(manifest.read_bytes())
    payload["files"][0]["path"] = "../informe.json"
    manifest.write_bytes(canonical_bytes(payload))
    traversal = cli("verify", str(bundle), "--manifest", str(manifest))
    assert traversal.returncode == 2 and traversal.stdout == b""
    payload["files"][0]["path"] = "informe.json"
    payload["files"][0]["sha256"] = "not-a-hash"
    manifest.write_bytes(canonical_bytes(payload))
    bad_hash = cli("verify", str(bundle))
    assert bad_hash.returncode == 2 and bad_hash.stdout == b""


def test_symlink_manifest_and_out_of_order_rejected(tmp_path):
    bundle = copy_bundle(tmp_path)
    manifest = seal(bundle)
    alias = tmp_path / "manifest-link.json"
    alias.symlink_to(manifest)
    linked = cli("verify", str(bundle), "--manifest", str(alias))
    assert linked.returncode == 2
    payload = json.loads(manifest.read_bytes())
    payload["files"] = list(reversed(payload["files"]))
    manifest.write_bytes(canonical_bytes(payload))
    unordered = cli("verify", str(bundle))
    assert unordered.returncode == 2


def test_main_dispatch_and_invalid_fecha(tmp_path, capsys):
    bundle = copy_bundle(tmp_path)
    assert main(["manifest", str(bundle), "--fecha", "2026-12-25", "--seed", "demo"]) == 0
    printed = capsys.readouterr()
    assert printed.err == ""
    payload = json.loads(printed.out)
    assert payload["fecha"] == "2026-12-25"
    (bundle / "manifest.json").write_bytes(printed.out.encode())
    assert main(["verify", str(bundle)]) == 0
    capsys.readouterr()
    bad = cli("manifest", str(bundle), "--fecha", "ayer")
    assert bad.returncode == 2 and bad.stdout == b""
    assert bad.stderr.startswith(b"Error de formato: ")


def test_fifo_and_duplicate_keys_are_rejected(tmp_path):
    bundle = copy_bundle(tmp_path)
    seal(bundle)
    os.mkfifo(bundle / "pipe")
    fifo = cli("verify", str(bundle))
    assert fifo.returncode == 2
    (bundle / "pipe").unlink()
    raw = (bundle / "manifest.json").read_bytes()
    (bundle / "manifest.json").write_bytes(b'{"schema":"x",' + raw[1:])
    duplicate = cli("verify", str(bundle))
    assert duplicate.returncode == 2


def test_html_and_markdown_escape_untrusted_names(tmp_path):
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    name = '<script> | [link](javascript:alert(1)).txt'
    (bundle / name).write_text("x\n", encoding="utf-8")
    write_manifest(bundle, bundle / "manifest.json")
    (bundle / name).write_text("y\n", encoding="utf-8")
    md = cli("verify", str(bundle), "--format", "md")
    html = cli("verify", str(bundle), "--format", "html")
    assert md.returncode == html.returncode == 1
    assert b"<script>" not in md.stdout
    assert b"[link](javascript:" not in md.stdout
    assert b"&lt;script&gt;" in html.stdout
    assert b"<script>" not in html.stdout
    assert b"javascript:" not in html.stdout
    _HtmlGuard().feed(html.stdout.decode())
