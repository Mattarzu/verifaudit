import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

TOOL = Path(__file__).resolve().parent
REPO = TOOL.parents[1]
SCHEMA = "verifaudit-report-diff-result/v1"


def result(verdict="NO_REGRESSION", reason="comparable_scope", regressions=(), gaps=()):
    return dict(schema=SCHEMA, verdict=verdict, reason=reason,
                regressions=list(regressions), coverage_gaps=list(gaps))


def regression(task):
    return dict(task=task, code="state_deteriorated")


class RenderCLI(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "result.json"

    def run_case(self, source=None, *, path=None, code):
        if source is not None:
            self.path.write_bytes(source if isinstance(source, bytes) else json.dumps(source).encode())
        run = subprocess.run([sys.executable, str(TOOL / "render.py"), str(path or self.path)],
                             cwd=REPO, capture_output=True, timeout=5)
        self.assertEqual(run.returncode, code, (run.stdout, run.stderr))
        return run

    def test_mixed_permutation_and_literal_labels(self):
        raw = (TOOL / "fixtures" / "mixto.json").read_bytes()
        old = self.run_case(raw, code=1)
        data = json.loads(raw)
        data["regressions"].reverse()
        data["coverage_gaps"].append(dict(task="C", code="missing_task", arm="both"))
        ordered = self.run_case(data, code=1).stdout
        data["regressions"].reverse()
        data["coverage_gaps"].reverse()
        self.assertEqual(ordered, self.run_case(data, code=1).stdout)
        self.assertIn(b"Resultado declarado:", old.stdout)
        self.assertIn(b"## Regresiones\n\nTotal: 3.", old.stdout)
        self.assertIn("## Brechas de cobertura\n\nTotal: 1.".encode(), old.stdout)
        for line in old.stdout.splitlines():
            if b"<literal>" in line:
                self.assertTrue(line.startswith(b"    {"))
                self.assertIn(b"[s\\u00ed](inactivo)", line)
        self.assertEqual(old.stderr, b"")
        self.assertTrue(old.stdout.endswith(b"\n") and not old.stdout.endswith(b"\n\n"))

    def test_real_producer_all_four_codes(self):
        loc = REPO / "fixtures/report_diff"
        for baseline, head, descriptor, code, reason in [
            ("baseline.json", "head.json", "descriptor.json", 1, "task_regressed"),
            ("baseline.json", "baseline.json", "descriptor-same.json", 0, "comparable_scope"),
            ("baseline.json", "head.json", None, 3, "missing_anchor"),
            ("absent.json", "head.json", None, 2, "input_unavailable"),
        ]:
            with self.subTest(reason=reason):
                args = [sys.executable, "-m", "verifaudit.report_diff", str(loc / baseline), str(loc / head)]
                if descriptor:
                    args += ["--descriptor", str(loc / descriptor)]
                upstream = subprocess.run(args, cwd=REPO, capture_output=True, timeout=5)
                self.assertEqual(upstream.returncode, code, upstream.stderr)
                output = self.run_case(upstream.stdout, code=code)
                self.assertEqual(output.stderr, b"")
                self.assertIn(reason.encode(), output.stdout)
                if code == 1:
                    self.assertIn(b"## Regresiones\n\nTotal: 2.", output.stdout)
                    self.assertIn(b"## Brechas de cobertura\n\nTotal: 1.", output.stdout)
                if code == 0:
                    self.assertIn(b"Sin regresi", output.stdout)
                    self.assertIn(b"no equivale a", output.stdout)

    def test_all_valid_gap_shapes(self):
        gaps = [
            dict(task="a", code="missing_task", arm="both"),
            dict(task="b", code="lost_coverage", baseline="hallazgos", head="tarea_invalida"),
            dict(task="c", code="not_comparable_task", baseline="no_evaluable", head="sana"),
        ]
        output = self.run_case(result("INCONCLUSIVE", "incomplete_coverage", gaps=gaps), code=3)
        self.assertIn(b"Total: 3.", output.stdout)
        self.assertIn(b'"arm": "both"', output.stdout)

    def test_upstream_invalid_is_distinct_from_local_invalid(self):
        upstream = self.run_case(result("INVALID", "duplicate_key"), code=2)
        self.assertIn(b"**Veredicto:** INVALID", upstream.stdout)
        self.assertEqual(upstream.stderr, b"")
        local = self.run_case(b'{"reason":"one","reason":"two"}', code=2)
        self.assertEqual((local.stdout, local.stderr), (b"", b"invalid_result\n"))

    def test_strict_shapes_and_coherence(self):
        for data in [
            b'{"reason":', b"\xff", b'{"reason": NaN}', b"1",
            {**result(), "schema": "unknown"}, {**result(), "verdict": "GREEN"},
            {**result(), "unexpected": None},
            result("NO_REGRESSION", "comparable_scope", gaps=[dict(task="a", code="missing_task", arm="head")]),
            result("REGRESSION", "task_regressed"),
            result("INCONCLUSIVE", "incomplete_coverage"),
            result("INCONCLUSIVE", "missing_anchor", [regression("a")]),
            result("INVALID", "unverified_external_reason"),
            result("REGRESSION", "task_regressed", [regression("a"), regression("a")]),
            result("REGRESSION", "task_regressed", [regression("../private")]),
            result("REGRESSION", "task_regressed", [dict(regression("a"), head="sana")]),
            result("REGRESSION", "task_regressed", [
                dict(task="a", code="new_risk", cause="verificador_injusto", category="mutantes", name="M1")]),
            result("INCONCLUSIVE", "incomplete_coverage", gaps=[
                dict(task="a", code="lost_coverage", baseline="no_evaluable", head="sana")]),
        ]:
            with self.subTest(data=data):
                r = self.run_case(data, code=2)
                self.assertEqual((r.stdout, r.stderr), (b"", b"invalid_result\n"))

    def test_symlink_ancestor_and_fifo_rejected(self):
        self.path.write_text(json.dumps(result()))
        symlink = self.root / "link"
        symlink.symlink_to(self.path)
        nested = self.root / "inner"
        nested.mkdir()
        (nested / "f.json").write_text(json.dumps(result()))
        ancestor = self.root / "folder"
        ancestor.symlink_to(nested, target_is_directory=True)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (symlink, ancestor / "f.json", fifo):
            with self.subTest(path=path.name):
                r = self.run_case(path=path, code=2)
                self.assertEqual((r.stdout, r.stderr), (b"", b"invalid_result\n"))

    def test_exact_byte_limit(self):
        base = json.dumps(result()).encode()
        self.run_case(base.ljust(1_048_576), code=0)
        r = self.run_case(base.ljust(1_048_577), code=2)
        self.assertEqual((r.stdout, r.stderr), (b"", b"input_limit\n"))

    def test_exact_task_limit(self):
        rows = [regression(f"task-{i}") for i in range(201)]
        self.run_case(result("REGRESSION", "task_regressed", rows[:200]), code=1)
        r = self.run_case(result("REGRESSION", "task_regressed", rows), code=2)
        self.assertEqual((r.stdout, r.stderr), (b"", b"input_limit\n"))

    def test_exact_row_limit(self):
        rows = [dict(task="a", code="new_risk", cause="verificador_debil",
                     category="mutantes", name=f"M{i}") for i in range(4097)]
        self.run_case(result("REGRESSION", "task_regressed", rows[:4096]), code=1)
        r = self.run_case(result("REGRESSION", "task_regressed", rows), code=2)
        self.assertEqual((r.stdout, r.stderr), (b"", b"input_limit\n"))


if __name__ == "__main__":
    unittest.main()
