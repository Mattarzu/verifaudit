import hashlib
import html
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "fixtures"
ERROR = "Error: informe de entrada inválido.\n".encode()


class RenderTest(unittest.TestCase):
    def run_cli(self, path):
        return subprocess.run([sys.executable, str(ROOT / "generar.py"), str(path)],
                              capture_output=True, timeout=5, check=False)

    def from_bytes(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entrada.json"
            path.write_bytes(raw)
            return self.run_cli(path)

    def assert_invalid(self, result):
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", ERROR))

    def test_goldens_score_digest_rows_and_determinism(self):
        for name in ("report.json", "report-v1.json"):
            with self.subTest(name=name):
                path = FIXTURES / name
                raw = path.read_bytes()
                res = self.run_cli(path)
                self.assertEqual((res.returncode, res.stderr), (0, b""))
                self.assertEqual(res.stdout, self.run_cli(path).stdout)
                out = html.unescape(res.stdout.decode())
                for item in ("Tareas totales: 4", "Evaluables: 2", "Sanas: 1", "Con hallazgos: 1",
                             "No evaluables: 1", "Inválidas: 1", "**50/100**",
                             "## Qué no se pudo evaluar", hashlib.sha256(raw).hexdigest()):
                    self.assertIn(item, out)
                for row in json.loads(raw)["tasks"]:
                    self.assertIn(f'| {row["task"]} | {row["status"]} |', out)
                    for f in row["findings"]:
                        self.assertIn(" / ".join(f[k] for k in ("category", "cause", "name")), out)

    def test_null_score_keeps_all_three_rows_and_is_not_zero(self):
        path = FIXTURES / "verifaudit-nativo-nube.json"
        res = self.run_cli(path)
        self.assertEqual(res.returncode, 0)
        out = html.unescape(res.stdout.decode())
        self.assertIn("**N/A**", out)
        self.assertNotIn("**0/100**", out)
        self.assertIn("No evaluables: 3", out)
        section = out.split("## Qué no se pudo evaluar", 1)[1].split("## Limitaciones", 1)[0]
        for row in json.loads(path.read_bytes())["tasks"]:
            self.assertIn("- " + row["task"] + ":", section)

    def test_strict_json_and_counts(self):
        for raw in (b'{', b'{"outer":{"a":1,"a":2}}', b'{"x":NaN}', bytes([255]),
                    b'[]'):
            with self.subTest(raw=raw):
                self.assert_invalid(self.from_bytes(raw))
        for container, key, value in (("", "schema_version", 3), ("", "schema_version", True),
                                       ("", "schema_version", 2.0), ("", "tasks", []),
                                       ("summary", "total", 5), ("summary", "evaluable", True),
                                       ("summary", "score", None), ("summary", "counts", {})):
            with self.subTest(key=key, value=value):
                doc = json.loads((FIXTURES / "report.json").read_bytes())
                (doc[container] if container else doc)[key] = value
                self.assert_invalid(self.from_bytes(json.dumps(doc).encode()))

    def test_regular_file_and_exact_byte_limit(self):
        raw = (FIXTURES / "report.json").read_bytes().ljust(1024 * 1024)
        self.assertEqual(self.from_bytes(raw).returncode, 0)
        self.assert_invalid(self.from_bytes(raw + b" "))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assert_invalid(self.run_cli(root))
            link = root / "enlace"
            link.symlink_to(FIXTURES / "report.json")
            self.assert_invalid(self.run_cli(link))
            fifo = root / "fifo"
            os.mkfifo(fifo)
            self.assert_invalid(self.run_cli(fifo))

    def test_untrusted_labels_are_plain_text(self):
        doc = json.loads((FIXTURES / "report.json").read_bytes())
        doc["tasks"][0]["task"] = "a|b\n<script>"
        res = self.from_bytes(json.dumps(doc).encode())
        self.assertEqual(res.returncode, 0)
        result = res.stdout.decode()
        self.assertIn("a&#124;b[U+000A]&#60;script&#62;", result)
        self.assertNotIn("<script>", result)
