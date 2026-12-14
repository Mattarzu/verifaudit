import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from verifaudit.report_diff.__main__ import Invalid, compare, main

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "fixtures" / "report_diff"
STATES = ("sana", "hallazgos", "no_evaluable", "tarea_invalida")
CANARY = "unpublished-synthetic-evidence"


def dump(obj):
    return (json.dumps(obj, sort_keys=True, ensure_ascii=False) + "\n").encode()


def finding(cause, name="negative", category="mutantes", detail=CANARY):
    return dict(cause=cause, category=category, name=name, detail=detail)


def row(task, status="sana", findings=None):
    if findings is None:
        findings = {
            "sana": [],
            "hallazgos": [finding("verificador_debil")],
            "no_evaluable": [finding("no_evaluable", "")],
            "tarea_invalida": [finding("referencia_falla", "example", "referencia")],
        }[status]
    return dict(task=task, status=status, findings=findings)


def report(*rows, version=2):
    counts = {state: sum(row["status"] == state for row in rows) for state in STATES}
    evaluable = counts["sana"] + counts["hallazgos"]
    return dict(schema_version=version, tasks=list(rows),
                summary=dict(total=len(rows), evaluable=evaluable, counts=counts,
                             score=counts["sana"] * 100 // evaluable if evaluable else None))


def pin(baseline, head, required=("A", "B")):
    def arm(data, source):
        return dict(source_sha=source * 40, report_sha256=hashlib.sha256(data).hexdigest(),
                    corpus_sha256="c" * 64, config=dict(rubric_sha256="d" * 64,
                                                       repetitions=3, timeout_ms=1000))
    return dict(schema="verifaudit-report-diff/v1", required_tasks=list(required),
                baseline=arm(baseline, "a"), head=arm(head, "b"))


def evaluate(baseline, head, required=("A", "B")):
    left, right = dump(baseline), dump(head)
    return compare(left, right, dump(pin(left, right, required)))


class CompareTests(unittest.TestCase):
    def test_equal_rate_hides_regression_and_permutation_is_identical(self):
        left = [row("A", "hallazgos"), row("B")]
        right = [row("A"), row("B", "hallazgos")]
        got = evaluate(report(*left), report(*right))
        self.assertEqual(got["verdict"], "REGRESSION")
        self.assertEqual(got["regressions"], [
            {"task": "B", "code": "new_risk", "cause": "verificador_debil",
             "category": "mutantes", "name": "negative"},
            {"task": "B", "code": "state_deteriorated"},
        ])
        perm = evaluate(report(*left[::-1]), report(*right[::-1]), ("B", "A"))
        self.assertEqual(dump(got), dump(perm))

    def test_higher_score_does_not_restore_coverage(self):
        baseline = report(row("A", "hallazgos"), row("B"))
        head = report(row("A", "no_evaluable"), row("B"))
        self.assertLess(baseline["summary"]["score"], head["summary"]["score"])
        got = evaluate(baseline, head)
        self.assertEqual(got["verdict"], "INCONCLUSIVE")
        self.assertEqual(got["coverage_gaps"], [{"task": "A", "code": "lost_coverage",
                                               "baseline": "hallazgos", "head": "no_evaluable"}])

    def test_compound_preserves_regression_and_lost_coverage(self):
        baseline, head, pins = ((FIXTURES / path).read_bytes() for path in
                                ("baseline.json", "head.json", "descriptor.json"))
        got = compare(baseline, head, pins)
        self.assertEqual(got["verdict"], "REGRESSION")
        self.assertEqual([r["task"] for r in got["regressions"]], ["A", "A"])
        self.assertEqual([r["task"] for r in got["coverage_gaps"]], ["B"])
        self.assertNotIn(CANARY, dump(got).decode())

    def test_changed_messages_and_repeated_diagnostics_are_not_regressions(self):
        baseline = report(row("A", "hallazgos"), row("B"))
        head = report(row("A", "hallazgos", [finding("verificador_debil", detail="changed"),
                                            finding("verificador_debil", detail="another")]), row("B"))
        self.assertEqual(evaluate(baseline, head)["verdict"], "NO_REGRESSION")

    def test_new_risk_in_already_unhealthy_task(self):
        baseline = report(row("A", "hallazgos"), row("B"))
        head = report(row("A", "hallazgos", [finding("verificador_debil"),
                                            finding("verificador_injusto", "alt", "alternativas")]),
                      row("B"))
        got = evaluate(baseline, head)
        self.assertEqual(got["verdict"], "REGRESSION")
        self.assertEqual(got["regressions"], [
            {"task": "A", "code": "new_risk", "cause": "verificador_injusto",
             "category": "alternativas", "name": "alt"},
        ])

    def test_version_profile_and_unpinned_cannot_attribute_regression(self):
        before, after = report(row("A"), row("B")), report(row("A", "hallazgos"), row("B"))
        self.assertEqual(compare(dump(before), dump(after))["reason"], "missing_anchor")
        old = dict(before, schema_version=1)
        self.assertEqual(evaluate(old, after)["reason"], "incompatible_report_version")
        left, right = dump(before), dump(after)
        for field in ("corpus_sha256", "rubric_sha256", "repetitions", "timeout_ms"):
            with self.subTest(field=field):
                value = pin(left, right)
                target = value["head"]
                if field != "corpus_sha256":
                    target = target["config"]
                target[field] = {"repetitions": 2, "timeout_ms": 1}.get(field, "e" * 64)
                got = compare(left, right, dump(value))
                self.assertEqual(got["verdict"], "INCONCLUSIVE")
                self.assertEqual(got["reason"], "incompatible_profile")
                self.assertFalse(got["regressions"])

    def test_omission_and_unknown_score(self):
        left = report(row("A"), row("B"))
        self.assertEqual(evaluate(left, report(row("A")))["coverage_gaps"],
                         [{"task": "B", "code": "missing_task", "arm": "head"}])
        unknown = report(row("A", "no_evaluable"), row("B", "tarea_invalida"))
        self.assertIsNone(unknown["summary"]["score"])
        self.assertEqual(evaluate(unknown, unknown)["verdict"], "INCONCLUSIVE")
        former = dump(unknown)
        unknown["summary"]["score"] = 0
        latter = dump(unknown)
        with self.assertRaisesRegex(Invalid, "^summary_mismatch$"):
            compare(former, latter, dump(pin(former, latter)))

    def test_strict_keys_and_no_bool_counts(self):
        base = report(row("A"), row("B"))
        for corrupted, diagnostic in (
            (report(row("A"), row("A")), "duplicate_task"),
            (dict(base, unexpected=CANARY), "unexpected_fields"),
            (dict(base, tasks=[dict(row("A"), findings=[finding("verificador_debil")])]),
             "task_state_mismatch"),
            (dict(base, summary=dict(base["summary"], evaluable=True)), "summary_mismatch"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(Invalid, f"^{diagnostic}$"):
                evaluate(base, corrupted)
        raw = dump(base)
        with self.assertRaisesRegex(Invalid, "^duplicate_key$"):
            compare(b'{"schema_version":2,"schema_version":2}', raw)
        with self.assertRaisesRegex(Invalid, "^invalid_json$"):
            compare(b'{"schema_version":NaN}', raw)
        with self.assertRaisesRegex(Invalid, "^report_hash_mismatch$"):
            compare(raw, raw + b" ", dump(pin(raw, raw)))

    def test_candidate_repeat_consistency_and_optional_declaration(self):
        candidate = dict(category="mutantes", name="neg", status="fail", reason=CANARY,
                         trials=["fail"] * 3, declared_equivalent=True)
        good = report(dict(row("A"), candidates=[candidate]), row("B"))
        self.assertEqual(evaluate(good, good)["verdict"], "NO_REGRESSION")
        for bad, diagnostic in (
            ([candidate, candidate], "duplicate_candidate"),
            ([dict(candidate, trials=["fail"])], "invalid_candidate"),
            ([dict(candidate, trials=["pass"] * 3)], "inconsistent_trials"),
        ):
            with self.subTest(diagnostic=diagnostic), self.assertRaisesRegex(Invalid, f"^{diagnostic}$"):
                evaluate(good, report(dict(row("A"), candidates=bad), row("B")))

    def test_maximum_task_count(self):
        rows = [row(str(index)) for index in range(201)]
        with self.assertRaisesRegex(Invalid, "^invalid_tasks$"):
            compare(dump(report(*rows)), dump(report(row("A"))))


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
        proc = subprocess.run([sys.executable, "-m", "verifaudit.report_diff", *map(str, args)],
                              cwd=ROOT, env=env, text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.stderr, "")
        self.assertNotIn(CANARY, proc.stdout)
        return proc.returncode, json.loads(proc.stdout)

    def test_cli_all_exit_codes(self):
        baseline, head, desc = (FIXTURES / name for name in
                                ("baseline.json", "head.json", "descriptor.json"))
        same = FIXTURES / "descriptor-same.json"
        for args, code, verdict in (
            ((baseline, head, "--descriptor", desc), 1, "REGRESSION"),
            ((baseline, head), 3, "INCONCLUSIVE"),
            ((baseline, baseline, "--descriptor", same), 0, "NO_REGRESSION"),
            ((baseline, head, "--descriptor", same), 2, "INVALID"),
        ):
            with self.subTest(verdict=verdict):
                rc, got = self.run_cli(*args)
                self.assertEqual((rc, got["verdict"]), (code, verdict))

    def test_network_and_process_usage_denied_by_test(self):
        baseline = FIXTURES / "baseline.json"
        out = io.StringIO()
        with (patch("socket.socket", side_effect=AssertionError("unexpected network")),
              patch("subprocess.Popen", side_effect=AssertionError("unexpected process")),
              patch("os.system", side_effect=AssertionError("unexpected shell")),
              contextlib.redirect_stdout(out)):
            code = main([str(baseline), str(FIXTURES / "head.json"), "--descriptor",
                         str(FIXTURES / "descriptor.json")])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["verdict"], "REGRESSION")

    def test_cli_rejects_links_fifos_and_large_files(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            baseline = FIXTURES / "baseline.json"
            leaf, folder, big, fifo, hard = (root / name for name in
                                             ("leaf", "folder", "big", "fifo", "hard"))
            leaf.symlink_to(baseline)
            folder.symlink_to(FIXTURES, target_is_directory=True)
            big.write_bytes(b" " * (256 * 1024 + 1))
            os.mkfifo(fifo)
            regular = root / "regular"
            regular.write_bytes(baseline.read_bytes())
            os.link(regular, hard)
            for path in (leaf, folder / "baseline.json", big, fifo, hard):
                with self.subTest(name=path.name):
                    rc, got = self.run_cli(baseline, path)
                    self.assertEqual((rc, got["verdict"]), (2, "INVALID"))
                    self.assertNotIn(str(root), json.dumps(got))
