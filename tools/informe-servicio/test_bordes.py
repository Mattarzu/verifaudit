"""Additional report rendering cases not covered by the original fixtures."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


class ReportBoundariesTest(unittest.TestCase):
    def run_raw(self, raw):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_bytes(raw)
            return subprocess.run(
                [sys.executable, str(HERE / "generar.py"), str(path)],
                capture_output=True, timeout=5, check=False,
            )

    def render(self, report):
        run = self.run_raw(json.dumps(report).encode("utf-8"))
        self.assertEqual((run.returncode, run.stderr), (0, b""))
        return run.stdout.decode("utf-8")

    def test_empty_report_has_no_coverage_and_no_rows(self):
        report = {
            "schema_version": 2,
            "summary": {
                "total": 0, "evaluable": 0, "score": None,
                "counts": dict.fromkeys(("sana", "hallazgos", "no_evaluable", "tarea_invalida"), 0),
            },
            "tasks": [],
        }
        output = self.render(report)
        self.assertIn("- Tareas totales: 0\n", output)
        self.assertIn("- Evaluables: 0\n", output)
        self.assertIn("- Score: **N/A**\n", output)
        self.assertNotIn("## Qué no se pudo evaluar", output)
        rows = output.split("## Resultados por tarea\n\n", 1)[1].split("\n\n", 1)[0]
        self.assertEqual(len(rows.splitlines()), 2)

    def test_markdown_asterisk_in_task_remains_literal(self):
        report = json.loads((HERE / "fixtures" / "report.json").read_bytes())
        report["tasks"][0]["task"] = "Uno *dos*"
        output = self.render(report)
        self.assertIn("| Uno &#42;dos&#42; | tarea_invalida |", output)
        self.assertNotIn("*dos*", output)

    def test_duplicate_root_key_rejects_otherwise_valid_report(self):
        report = json.loads((HERE / "fixtures" / "report.json").read_bytes())
        raw = json.dumps(report)
        valid = self.run_raw(raw.encode("utf-8"))
        self.assertEqual((valid.returncode, valid.stderr), (0, b""))
        self.assertIn(b"# Informe de servicio VerifAudit", valid.stdout)

        # Duplicate the same value: no other validation rule changes.
        key = json.dumps("schema_version")
        value = json.dumps(report["schema_version"])
        duplicated = ("{" + key + ": " + value + ", " + raw[1:]).encode("utf-8")
        invalid = self.run_raw(duplicated)
        self.assertEqual(
            (invalid.returncode, invalid.stdout, invalid.stderr),
            (2, b"", "Error: informe de entrada inválido.\n".encode("utf-8")),
        )

    def test_underscore_is_literal_in_the_raw_markdown_table(self):
        report = json.loads((HERE / "fixtures" / "report.json").read_bytes())
        report["tasks"][0]["task"] = "uno_dos"
        output = self.render(report)
        table = output.split("## Resultados por tarea\n\n", 1)[1].split("\n\n", 1)[0]
        rows = [line for line in table.splitlines() if line.startswith("| uno")]
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].startswith("| uno&#95;dos | tarea_invalida |"), rows[0])
        self.assertNotIn("uno_dos", table)
