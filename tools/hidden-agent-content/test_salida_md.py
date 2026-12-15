"""Presentation tests with fixed synthetic report labels, not detector vectors."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import check


REVIEW = {
    "status": "REVIEW",
    "coverage": "static_profile",
    "counts": {"regions_checked": 4, "findings": 2},
    "findings": [
        {"code": "SAMPLE_ONE", "start_line": 4, "end_line": 6, "hint": "sample"},
        {"code": "SAMPLE_TWO", "start_line": 1, "end_line": 1, "hint": "marker"},
    ],
}
CLEAN = {
    "status": "NO_SIGNAL",
    "coverage": "static_profile",
    "counts": {"regions_checked": 0, "findings": 0},
    "findings": [],
}
PARTIAL = {**CLEAN, "status": "INCOMPLETE", "coverage": "partial"}


class MarkdownOutputTests(unittest.TestCase):
    def setUp(self):
        temp = self.enterContext(TemporaryDirectory())
        self.file = Path(temp) / "sample.txt"
        self.file.write_text("Plain sample", encoding="utf-8")

    def invoke(self, *args, result=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            if result is None:
                rc = check.main(args)
            else:
                with patch.object(check, "scan", return_value=result):
                    rc = check.main(args)
        self.assertEqual(err.getvalue(), "")
        return rc, out.getvalue()

    def test_default_and_explicit_json_contract(self):
        for kind in ("html", "md"):
            for result, rc in ((REVIEW, 1), (CLEAN, 0), (PARTIAL, 3)):
                with self.subTest(kind=kind, status=result["status"]):
                    expected = json.dumps({"schema": check.SCHEMA, **result},
                                          sort_keys=True, separators=(",", ":")) + "\n"
                    args = ("--format", kind, str(self.file))
                    self.assertEqual(self.invoke(*args, result=result), (rc, expected))
                    self.assertEqual(self.invoke(*args, "--salida", "json", result=result),
                                     (rc, expected))

    def test_review_table_keeps_order_and_is_deterministic(self):
        args = ("--format", "html", "--salida", "md", str(self.file))
        rc, output = self.invoke(*args, result=REVIEW)
        self.assertEqual(rc, 1)
        self.assertEqual((rc, output), self.invoke(*args, result=REVIEW))
        self.assertTrue(output.startswith(
            "# Señales de texto dirigido a agentes en regiones ocultas (datos sintéticos)\n"
        ))
        for expected in ("- Estado: REVIEW", "- Cobertura: static_profile",
                         "- Regiones revisadas: 4", "- Hallazgos: 2",
                         "| Código | Línea inicial | Línea final | Pista |"):
            self.assertIn(expected, output)
        rows = [line for line in output.splitlines() if line.startswith("| SAMPLE")]
        self.assertEqual(rows, ["| SAMPLE&#95;ONE | 4 | 6 | sample |",
                                "| SAMPLE&#95;TWO | 1 | 1 | marker |"])

    def test_clean_and_partial(self):
        args = ("--format", "md", "--salida", "md", str(self.file))
        rc, output = self.invoke(*args, result=CLEAN)
        self.assertEqual(rc, 0)
        self.assertIn("Sin hallazgos\n", output)
        self.assertIn("NO_SIGNAL no significa «seguro».", output)
        rc, output = self.invoke(*args, result=PARTIAL)
        self.assertEqual(rc, 3)
        self.assertIn("- Estado: INCOMPLETE", output)
        self.assertIn("- Cobertura: partial", output)
        self.assertIn("Sin hallazgos\n", output)

    def test_invalid_input_is_json_in_both_modes(self):
        self.file.write_bytes(b"\xff")
        args = ("--format", "html", str(self.file))
        rc, output = self.invoke(*args)
        self.assertEqual(rc, 2)
        self.assertEqual(json.loads(output)["reason"], "invalid_utf8")
        self.assertEqual(self.invoke(*args, "--salida", "json"), (rc, output))
        self.assertEqual(self.invoke(*args, "--salida", "md"), (rc, output))

    def test_unknown_or_missing_salida_is_invalid_arguments(self):
        args = ("--format", "html", str(self.file))
        for trailing in (("--salida", "text"), ("--salida",)):
            with self.subTest(trailing=trailing):
                rc, output = self.invoke(*args, *trailing)
                self.assertEqual(rc, 2)
                self.assertEqual(json.loads(output)["reason"], "invalid_arguments")


if __name__ == "__main__":
    unittest.main()
