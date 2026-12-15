import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import tier

HERE = Path(__file__).resolve().parent


class TierTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.temp = Path(directory.name)

    def run_cli(self, path):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = tier.main([str(path)])
        return rc, stdout.getvalue()

    def read(self, text):
        path = self.temp / "change-paths.txt"
        path.write_bytes(text if isinstance(text, bytes) else text.encode())
        rc, raw = self.run_cli(path)
        return rc, json.loads(raw)

    def test_required_individual_tiers_and_overlaps(self):
        for path, rc, level in (
            ("docs/guia.md", 0, "low"), ("src/app.py", 1, "medium"),
            (".github/workflows/ci.yml", 1, "high"), ("tests/test_auth.py", 1, "high"),
            ("tests/test_report.py", 1, "medium"), ("tests/samples.txt", 0, "low"),
            ("Makefile", 1, "medium"),
        ):
            with self.subTest(path=path):
                actual, report = self.read(path + "\n")
                self.assertEqual((actual, report["tier"]), (rc, level))
                self.assertEqual(report["paths"][0]["path"], path)
        self.assertEqual(self.read("tests/test_auth.py")[1]["paths"][0]["rule"], "sensitive_auth")

    def test_fixture_max_sorted_and_deterministic(self):
        path = HERE / "fixtures" / "mixed.txt"
        before = path.read_bytes()
        with patch("socket.socket", side_effect=AssertionError("network")), \
             patch("subprocess.Popen", side_effect=AssertionError("subprocess")):
            rc, raw = self.run_cli(path)
            self.assertEqual((rc, raw), self.run_cli(path))
        self.assertEqual(path.read_bytes(), before)
        result = json.loads(raw)
        self.assertEqual((rc, result["tier"]), (1, "high"))
        self.assertEqual(result["counts"], {"low": 1, "medium": 1, "high": 2})
        self.assertEqual([item["path"] for item in result["paths"]],
                         [".github/workflows/ci.yml", "docs/guia.md", "src/app.py", "tests/test_auth.py"])
        permuted = b"\n".join(reversed(before.splitlines())) + b"\n"
        self.assertEqual(json.loads(raw), self.read(permuted)[1])

    def test_lockfile_deploy_container_and_migration(self):
        for path, rule in (
            ("docs/Cargo.lock", "dependency_lock"), ("Dockerfile.ci", "container_build"),
            ("docs/migrations/step.md", "sensitive_migrations"),
            ("tools/prod-deploy.mjs", "sensitive_deploy"),
            ("src/payment_handler.ts", "sensitive_payment"),
            ("fixtures/secret-example.md", "sensitive_secret"),
        ):
            self.assertEqual(self.read(path)[1]["paths"][0]["rule"], rule)

    def test_no_paths_vs_invalid_paths(self):
        self.assertEqual(self.read(b""), (3, {"status": "EMPTY", "tier": None,
                                               "counts": {"low": 0, "medium": 0, "high": 0},
                                               "paths": []}))
        for raw in (b"\n", b"docs/a.md\n\n", b"/doc", b"../x", b"docs/../x", b"C:/x",
                    b"docs//x", b"docs\\x", b'"docs/x"', b"docs/a\x00.md"):
            with self.subTest(raw=raw):
                rc, result = self.read(raw)
                self.assertEqual((rc, result["status"], result["paths"]), (2, "INVALID", []))
        self.assertEqual(self.read(b"docs/\xff")[1]["reason"], "invalid_utf8")

    def test_input_limits_symlink_and_crlf(self):
        path = HERE / "fixtures" / "mixed.txt"
        alias = self.temp / "alias"
        alias.symlink_to(path)
        self.assertEqual(self.run_cli(alias)[0], 2)
        fifo = self.temp / "fifo"
        os.mkfifo(fifo)
        self.assertEqual(json.loads(self.run_cli(fifo)[1])["reason"], "not_regular")
        exact = ("docs/" + "x" * (256 * 1024 - 5)).encode()
        self.assertEqual(self.read(exact)[0], 0)
        self.assertEqual(self.read(exact + b"x")[1]["reason"], "byte_limit")
        self.assertEqual(self.read(b"docs/a.md\n" * 5000)[1]["counts"]["low"], 1)
        self.assertEqual(self.read(b"docs/a.md\n" * 5001)[1]["reason"], "path_limit")
        self.assertEqual(self.read("docs/guía.md\r\n")[1]["paths"][0]["path"], "docs/guía.md")


if __name__ == "__main__":
    unittest.main()
