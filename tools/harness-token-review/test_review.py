import contextlib
import copy
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import review

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"


def codex_counts(total):
    return {
        "input_tokens": total - 20,
        "output_tokens": 20,
        "cached_input_tokens": 10,
        "reasoning_output_tokens": 2,
        "total_tokens": total,
    }


class HarnessTests(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / "PATH_CANARY.json"
        self.doc = json.loads((FIXTURES / "opencode.json").read_bytes())

    def run_data(self, data=None):
        self.path.write_text(
            json.dumps(self.doc if data is None else data), encoding="utf-8"
        )
        return self.cli()

    def cli(self):
        result = subprocess.run(
            [sys.executable, str(HERE / "review.py"), str(self.path)],
            capture_output=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"PATH_CANARY", result.stdout)
        return result.returncode, result.stdout.decode("utf-8")

    def test_golden_literal_and_idempotence(self):
        expected = (FIXTURES / "opencode.expected.md").read_text(encoding="utf-8")
        self.assertEqual(self.run_data(), (0, expected))
        self.assertEqual(self.cli(), (0, expected))

    def test_evidenced_zero_and_distinct_calls(self):
        second = copy.deepcopy(self.doc["records"][0])
        second.update(id="m2", ordinal=2, usage_call_id="c2")
        second["attribution"].update(call_id="c2", tools=0, history=60)
        self.doc["records"].append(second)
        rc, out = self.run_data()
        self.assertEqual(rc, 0)
        self.assertIn(
            "| m2 | assistant_message | complete | 30 | 0 | 60 | 10 | 20 |", out
        )
        self.assertIn("Prefijo fijo de la sesión: 70 tokens.", out)
        self.assertIn("Llamadas con prefijo medido: 2.", out)
        self.doc["records"].reverse()
        self.assertEqual(self.run_data(), (rc, out))

    def test_partition_conflict_beats_missing_coverage(self):
        self.doc["coverage"] = "partial"
        self.doc["records"][0]["attribution"]["history"] = 51
        rc, out = self.run_data()
        self.assertEqual(rc, 1)
        self.assertIn("| 30 | 10 | 51 | 10 | 20 | input_partition_mismatch |", out)
        self.assertIn("Prefijo fijo de la sesión: UNKNOWN", out)

    def test_opencode_cache_requires_explicit_semantics(self):
        row = self.doc["records"][0]
        del row["attribution"]
        del row["usage"]["cache_semantics"]
        rc, out = self.run_data()
        self.assertEqual(rc, 3)
        self.assertIn("input nativo 70, input total UNKNOWN", out)
        self.assertIn("| UNKNOWN | UNKNOWN | UNKNOWN | UNKNOWN | UNKNOWN |", out)
        row["usage"]["cache_semantics"] = "fresh-disjoint-complete"
        rc, out = self.run_data()
        self.assertEqual(rc, 3)
        self.assertIn("input total 100, output 20, razonamiento 8", out)

    def test_partial_stays_partial_even_with_observed_prefix(self):
        self.doc["coverage"] = "partial"
        row = copy.deepcopy(self.doc["records"][0])
        row.update(id="m2", ordinal=2, usage_call_id=None, attribution=None)
        self.doc["records"].append(row)
        rc, out = self.run_data()
        self.assertEqual(rc, 3)
        self.assertIn("Prefijo fijo observado: 40 tokens.", out)
        self.assertIn("Llamadas con prefijo medido: 1.", out)
        self.assertIn("Prefijo fijo de la sesión: UNKNOWN", out)

    def test_duplicate_call_counts_once_and_conflicts_are_not_summed(self):
        row = copy.deepcopy(self.doc["records"][0])
        row.update(id="m2", ordinal=2)
        self.doc["records"].append(row)
        rc, out = self.run_data()
        self.assertEqual(rc, 0)
        self.assertIn("Prefijo fijo de la sesión: 40 tokens.", out)
        row["attribution"].update(system=31, history=49)
        rc, out = self.run_data()
        self.assertEqual(rc, 1)
        self.assertEqual(out.count("call_attribution_conflict"), 2)
        self.assertIn("Prefijo fijo observado: UNKNOWN", out)

    def test_codex_accumulated_is_final_observation_not_sum(self):
        self.doc = {
            "schema": review.SCHEMA,
            "source": "codex",
            "source_profile": review.PROFILES["codex"],
            "coverage": "complete",
            "records": [
                {
                    "id": f"o{i}",
                    "ordinal": i,
                    "usage": {
                        "last_token_usage": codex_counts(30),
                        "total_token_usage": codex_counts(total),
                    },
                }
                for i, total in enumerate((100, 160, 160), 1)
            ],
        }
        rc, out = self.run_data()
        self.assertEqual(rc, 3)
        self.assertIn("total_tokens=160.", out)
        self.assertNotIn("420", out)
        self.assertIn("Llamadas con prefijo medido: 0.", out)
        dupe = copy.deepcopy(self.doc["records"][-1])
        self.doc["records"].append(dupe)
        self.doc["records"].reverse()
        self.assertEqual(self.run_data(), (rc, out))
        dupe["usage"]["total_token_usage"]["total_tokens"] = 161
        rc, out = self.run_data()
        self.assertEqual(rc, 1)
        self.assertIn("evidence_id_conflict", out)
        self.assertIn("Acumulado final observado: UNKNOWN.", out)

    def test_malformed_inputs_never_emit_partial_table(self):
        for bad in (True, -1, 1.0, 2**63, "9"):
            with self.subTest(bad=bad):
                broken = copy.deepcopy(self.doc)
                broken["records"][0]["usage"]["input"] = bad
                rc, out = self.run_data(broken)
                self.assertEqual(rc, 2)
                self.assertEqual(
                    out, "# Harness token review: INVALID\n\ninvalid_counter\n"
                )
        for raw, reason in (
            (b'{"source":"opencode","source":"codex"}', "duplicate_key"),
            (b"\xff", "invalid_json"),
            (b" " * (256 * 1024 + 1), "size_limit"),
        ):
            self.path.write_bytes(raw)
            self.assertEqual(
                self.cli(), (2, f"# Harness token review: INVALID\n\n{reason}\n")
            )
        self.path.unlink()
        self.path.symlink_to(FIXTURES / "opencode.json")
        self.assertEqual(self.cli()[0], 2)
        self.path.unlink()
        os.mkfifo(self.path)
        self.assertIn("not_regular", self.cli()[1])

    def test_native_projections_only_and_no_network_or_process(self):
        self.path.write_text(json.dumps(self.doc), encoding="utf-8")
        stream = io.StringIO()
        with (
            patch.object(socket, "socket", side_effect=AssertionError("socket")),
            patch.object(subprocess, "Popen", side_effect=AssertionError("process")),
            contextlib.redirect_stdout(stream),
        ):
            self.assertEqual(review.main([str(self.path)]), 0)
        self.assertIn("Prefijo fijo observado: 40 tokens.", stream.getvalue())
        self.doc["records"][0]["content"] = "UNSUPPORTED_CANARY"
        rc, out = self.run_data()
        self.assertEqual(rc, 2)
        self.assertNotIn("UNSUPPORTED_CANARY", out)


if __name__ == "__main__":
    unittest.main()
