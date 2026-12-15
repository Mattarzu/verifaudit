"""Pin the precedence of static path classes and the JSON review suggestion."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tier import classify

CLI = Path(__file__).resolve().with_name("tier.py")


class ClassificationBoundaries(unittest.TestCase):
    def test_path_precedence_and_whole_tokens(self):
        cases = {
            ".GITHUB/Workflows/x.yml": ("high", "workflow"),
            ".github/workflows/deploy/yarn.lock": ("high", "workflow"),
            "deploy/Yarn.lock": ("high", "dependency_lock"),
            "DOCKERFILE": ("high", "container_build"),
            "build/app.Dockerfile": ("high", "container_build"),
            "src/auth/payment.ts": ("high", "sensitive_auth"),
            "docs/login-flow.md": ("high", "sensitive_login"),
            "docs/author.py": ("medium", "source"),
            "docs/oauth.md": ("low", "documentation_fixture_or_test"),
            "lib/notes.txt": ("medium", "source"),
            "crates/x/Makefile": ("medium", "source"),
            "src/docs/a.md": ("medium", "source"),
            "tests/README.MD": ("low", "documentation_fixture_or_test"),
            "fixtures/data.json": ("low", "documentation_fixture_or_test"),
            "docs/x/tests/a.md": ("low", "documentation_fixture_or_test"),
            "LICENSE": ("medium", "unclassified"),
        }
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(classify(path), expected)

    def test_cli_mixed_levels_uses_maximum_and_sorts_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            listed = Path(tmp) / "paths.txt"
            listed.write_text("src/docs/a.md\ndocs/oauth.md\n.GITHUB/Workflows/x.yml\n", encoding="utf-8")
            p = subprocess.run([sys.executable, str(CLI), str(listed)], check=False,
                               capture_output=True, timeout=5)
        self.assertEqual((p.returncode, p.stderr), (1, b""))
        self.assertEqual(json.loads(p.stdout), {
            "status": "SUGGESTED", "tier": "high", "counts": {"high": 1, "medium": 1, "low": 1},
            "paths": [
                {"path": ".GITHUB/Workflows/x.yml", "tier": "high", "rule": "workflow"},
                {"path": "docs/oauth.md", "tier": "low", "rule": "documentation_fixture_or_test"},
                {"path": "src/docs/a.md", "tier": "medium", "rule": "source"},
            ],
        })
