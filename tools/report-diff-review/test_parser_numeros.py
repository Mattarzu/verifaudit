"""Differentiate numeric parse failures from schema validation failures."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import render


FIXTURE = Path(__file__).resolve().parent / "fixtures" / "mixto.json"


def invoke(path):
    stdout, stderr = io.BytesIO(), io.StringIO()
    with io.TextIOWrapper(stdout, encoding="utf-8") as output:
        with redirect_stdout(output), redirect_stderr(stderr):
            code = render.main([str(path)])
        output.flush()
        return code, stdout.getvalue(), stderr.getvalue()


class NumberParsingTests(unittest.TestCase):
    def test_numbers_do_not_reach_schema_validation(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "number.json"
            for token in (b"1", b"1.25", b"NaN"):
                with self.subTest(token=token):
                    path.write_bytes(b'{"schema":' + token + b'}\n')
                    with patch.object(render, "validate", wraps=render.validate) as validate:
                        self.assertEqual(invoke(path), (2, b"", "invalid_result\n"))
                        validate.assert_not_called()

    def test_valid_fixture_reaches_schema_and_preserves_output(self):
        expected = invoke(FIXTURE)
        with patch.object(render, "validate", wraps=render.validate) as validate:
            actual = invoke(FIXTURE)
            validate.assert_called_once_with(json.loads(FIXTURE.read_bytes()))
        self.assertEqual(actual, expected)
        self.assertEqual((actual[0], actual[2]), (1, ""))
        self.assertIn(b"**Veredicto:** REGRESSION", actual[1])
