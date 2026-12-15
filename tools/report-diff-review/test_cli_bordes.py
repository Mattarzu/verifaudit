import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import render


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mixto.json"
FLAG = "--con-conteo-por-tarea"


def invoke(args):
    raw = io.BytesIO()
    stderr = io.StringIO()
    with io.TextIOWrapper(raw, encoding="utf-8") as stdout:
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                code = render.main(args)
            except SystemExit as exc:
                code = exc.code
        stdout.flush()
        return code, raw.getvalue(), stderr.getvalue()


class CLIBordes(unittest.TestCase):
    def test_regression_default_and_repeated_boolean_flag(self):
        default = invoke([str(FIXTURE)])
        with_count = invoke([str(FIXTURE), FLAG])
        repeated = invoke([str(FIXTURE), FLAG, FLAG])
        for code, out, err in (default, with_count, repeated):
            self.assertEqual((code, err), (1, ""))
            self.assertIn(b"**Veredicto:** REGRESSION", out)
        self.assertNotIn(b"## Conteo por tarea", default[1])
        self.assertIn(b"## Conteo por tarea", with_count[1])
        self.assertEqual(repeated, with_count)

    def test_help_prints_usage_on_stdout(self):
        code, out, err = invoke(["--help"])
        self.assertEqual((code, err), (0, ""))
        self.assertIn(b"usage:", out)

    def test_argument_errors_print_usage_on_stderr(self):
        for args in ([], ["--desconocido"], [str(FIXTURE), "--desconocido"]):
            with self.subTest(args=args):
                code, out, err = invoke(args)
                self.assertEqual((code, out), (2, b""))
                self.assertIn("usage:", err)
                self.assertIn("error:", err)

    def test_missing_file_and_directory(self):
        with TemporaryDirectory() as directory:
            for path in (Path(directory) / "inexistente.json", Path(directory)):
                with self.subTest(path=path):
                    self.assertEqual(invoke([str(path)]), (2, b"", "invalid_result\n"))

    def test_invalid_syntax_and_result_shape(self):
        valid = json.loads(FIXTURE.read_bytes())
        serialized = json.dumps(valid).encode()
        duplicate = b'{"reason":"task_regressed",' + serialized[1:]
        self.assertEqual(json.loads(duplicate), valid)
        with TemporaryDirectory() as directory:
            path = Path(directory) / "input.json"
            for label, raw in (
                ("número JSON", b'{"schema":1}'),
                ("clave duplicada", duplicate),
                ("campo extra", json.dumps({**valid, "extra": "control"}).encode()),
                ("motivo incoherente", json.dumps({**valid, "reason": "comparable_scope"}).encode()),
                ("UTF-8 inválido", bytes([255])),
            ):
                with self.subTest(label=label):
                    path.write_bytes(raw)
                    self.assertEqual(invoke([str(path)]), (2, b"", "invalid_result\n"))
