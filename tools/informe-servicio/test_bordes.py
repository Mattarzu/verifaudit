"""Additional report rendering cases not covered by the original fixtures."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent


class ReportBoundariesTest(unittest.TestCase):
    def render(self, report):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            run = subprocess.run(
                [sys.executable, str(HERE / "generar.py"), str(path)],
                capture_output=True, timeout=5, check=False,
            )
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
