import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
FIXTURE = HERE / "fixtures" / "mixto.json"
FLAG = "--con-conteo-por-tarea"
DEFAULT_SHA = "e02b537adccbc252d88836e21095f3e5941fd15985b29f19b2705c30ce9f5a64"


class ConteoPorTareaTest(unittest.TestCase):
    def run_cli(self, fixture, *flags):
        return subprocess.run([sys.executable, str(HERE / "render.py"), str(fixture), *flags],
                              capture_output=True, timeout=5, check=False)

    def test_default_matches_pinned_main_bytes(self):
        self.assertEqual(sorted(p.name for p in FIXTURE.parent.glob("*.json")), ["mixto.json"])
        result = self.run_cli(FIXTURE)
        self.assertEqual((result.returncode, result.stderr), (1, b""))
        self.assertEqual(hashlib.sha256(result.stdout).hexdigest(), DEFAULT_SHA)

    def test_table_sorted_literal_and_deterministic(self):
        one = self.run_cli(FIXTURE, FLAG)
        two = self.run_cli(FIXTURE, FLAG)
        self.assertEqual((one.returncode, one.stderr), (1, b""))
        self.assertEqual(one.stdout, two.stdout)
        table = one.stdout.decode().split("## Conteo por tarea\n", 1)[1]
        self.assertEqual(table.strip().splitlines(), [
            "| Tarea | Regresiones | Brechas de cobertura |", "| --- | ---: | ---: |",
            "| A&#32;&#91;sí&#93;&#40;inactivo&#41;&#32;&#60;literal&#62;&#32;&#96;marca&#96; | 3 | 0 |",
            "| B | 0 | 1 |",
        ])

    def test_each_return_code_and_empty_table(self):
        original = json.loads(FIXTURE.read_bytes())
        inputs = ((0, "NO_REGRESSION", "comparable_scope"), (1, "REGRESSION", "task_regressed"),
                  (2, "INVALID", "invalid_json"), (3, "INCONCLUSIVE", "missing_anchor"))
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / "report.json"
            for code, verdict, reason in inputs:
                with self.subTest(verdict=verdict):
                    data = original if code == 1 else dict(original, verdict=verdict, reason=reason,
                                                            regressions=[], coverage_gaps=[])
                    filename.write_text(json.dumps(data), encoding="utf-8")
                    base = self.run_cli(filename)
                    flagged = self.run_cli(filename, FLAG)
                    self.assertEqual((base.returncode, flagged.returncode), (code, code))
                    self.assertEqual((base.stderr, flagged.stderr), (b"", b""))
                    self.assertTrue(flagged.stdout.startswith(base.stdout))
                    self.assertEqual("Sin tareas con regresiones ni brechas" in flagged.stdout.decode(), code != 1)
            filename.write_bytes(b"{broken")
            for flags in ((), (FLAG,)):
                failed = self.run_cli(filename, *flags)
                self.assertEqual((failed.returncode, failed.stdout, failed.stderr), (2, b"", b"invalid_result\n"))

    def test_single_task_can_have_both_kinds_of_rows(self):
        doc = json.loads(FIXTURE.read_bytes())
        task = "x | Q"
        for row in doc["regressions"] + doc["coverage_gaps"]:
            row["task"] = task
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = self.run_cli(path, FLAG)
        self.assertEqual(result.returncode, 1)
        self.assertIn("| x&#32;&#124;&#32;Q | 3 | 1 |", result.stdout.decode())

    def test_permuted_regressions_render_same_bytes(self):
        doc = json.loads(FIXTURE.read_bytes())
        self.assertGreater(len(doc["regressions"]), 1)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            original = self.run_cli(path, FLAG)
            doc["regressions"].reverse()
            path.write_text(json.dumps(doc), encoding="utf-8")
            permuted = self.run_cli(path, FLAG)
        self.assertEqual((original.returncode, original.stderr), (1, b""))
        self.assertEqual((permuted.returncode, permuted.stderr), (1, b""))
        self.assertEqual(permuted.stdout, original.stdout)
