"""Contrato, controles negativos y usos externos de perfcheck."""

import json
import sqlite3
import unittest
from unittest.mock import patch

from verifaudit.perfcheck import ActionDB, compare, run_demo
from verifaudit.perfcheck.scenarios import _replay_catalog


class DemoTests(unittest.TestCase):
    def test_contract_and_counts(self):
        for scenario in ("ranking", "catalog"):
            for variant in ("optimized", "alternative", "faulty"):
                with self.subTest(scenario=scenario, variant=variant):
                    result = run_demo(scenario, variant)
                    self.assertEqual(result, json.loads(json.dumps(result, allow_nan=False)))
                    self.assertEqual(set(result), {
                        "scenario", "variant", "actions", "baseline", "candidate",
                        "mismatches", "baseline_mismatches", "first_failure",
                        "series", "patterns",
                    })
                    self.assertEqual(result["scenario"], scenario)
                    self.assertEqual(result["variant"], variant)
                    self.assertEqual(result["actions"], 100)
                    self.assertEqual(result["baseline_mismatches"], 0)
                    self.assertEqual([r["action"] for r in result["series"]], list(range(1, 101)))
                    self.assertEqual(sum(not r["ok"] for r in result["series"]),
                                     result["mismatches"])
                    for row in result["series"]:
                        self.assertEqual(set(row), {
                            "action", "base_reads", "candidate_reads",
                            "base_ms", "candidate_ms", "ok",
                        })
                        self.assertEqual(row["base_reads"], 1 + min(row["action"], 10))
                        self.assertEqual(row["candidate_reads"], 1)
                    for side, reads in (("baseline", 1055), ("candidate", 100)):
                        metrics = result[side]
                        self.assertEqual(set(metrics), {
                            "reads", "writes", "rows_returned", "p50_ms", "p95_ms",
                        })
                        self.assertEqual(metrics["reads"], reads)
                        self.assertEqual(metrics["writes"], 100)
                        rows = 1910 if side == "baseline" else 955
                        if side == "candidate" and variant == "alternative":
                            rows = 5050 if scenario == "ranking" else 1810
                        self.assertEqual(metrics["rows_returned"], rows)
                        self.assertGreaterEqual(metrics["p50_ms"], 0)
                        self.assertGreaterEqual(metrics["p95_ms"], metrics["p50_ms"])
                        patterns = [r for r in result["patterns"] if r["side"] == side]
                        self.assertEqual(sum(p["count"] for p in patterns), reads)
                        self.assertEqual(sum(p["rows_returned"] for p in patterns), rows)
                        for p in patterns:
                            self.assertEqual(set(p), {
                                "label", "count", "max_per_action", "side", "rows_returned",
                            })
                            if side == "baseline":
                                self.assertEqual(p["rows_returned"], 955)
                        self.assertEqual(max(p["max_per_action"] for p in patterns),
                                         10 if side == "baseline" else 1)

    def test_optimized_agrees_at_every_step_for_multiple_limits(self):
        for scenario in ("catalog", "ranking"):
            for limit in (1, 5, 10, 20, 25):
                with self.subTest(scenario=scenario, limit=limit):
                    r = run_demo(scenario, limit=limit)
                    self.assertEqual((r["mismatches"], r["baseline_mismatches"]), (0, 0))
                    self.assertIsNone(r["first_failure"])
                    self.assertTrue(all(row["ok"] for row in r["series"]))
                    if scenario == "ranking":
                        expected = 100 + sum(min(i, limit, 20) for i in range(1, 101))
                        self.assertEqual(r["baseline"]["reads"], expected)

    def test_ranking_negative_control_and_tie_break(self):
        r = run_demo("ranking", "faulty")
        self.assertEqual(r["mismatches"], 80)
        failure = r["first_failure"]
        self.assertEqual(failure["action"], 21)
        self.assertEqual(failure["expected"][:2], [[1, "J01", 500], [18, "J18", 300]])
        self.assertEqual(failure["actual"][:2], [[1, "J01", 500], [1, "J01", 490]])
        all_places = run_demo("ranking", "faulty", 20)["first_failure"]["expected"]
        self.assertEqual([r[0] for r in all_places if r[2] == 130], [6, 9])

    def test_alternative_agrees_at_every_step_for_multiple_limits(self):
        for scenario in ("ranking", "catalog"):
            for limit in (1, 2, 5, 10, 20, 25):
                with self.subTest(scenario=scenario, limit=limit):
                    r = run_demo(scenario, "alternative", limit)
                    self.assertEqual((r["mismatches"], r["baseline_mismatches"]), (0, 0))
                    self.assertIsNone(r["first_failure"])
                    self.assertTrue(all(row["ok"] for row in r["series"]))

    def test_alternative_depends_on_its_own_sqlite_rows(self):
        read = ActionDB.read

        def remove_rows(db, label, sql, params=()):
            rows = read(db, label, sql, params)
            if label in {"ranking.partidas", "catalogo.productos"}:
                return []
            return rows

        with patch.object(ActionDB, "read", new=remove_rows):
            for scenario in ("ranking", "catalog"):
                with self.subTest(scenario=scenario):
                    r = run_demo(scenario, "alternative")
                    self.assertEqual(r["baseline_mismatches"], 0)
                    self.assertEqual(r["mismatches"], 100)
                    self.assertEqual(r["first_failure"]["actual"], [])
                    self.assertTrue(r["first_failure"]["expected"])
                    self.assertEqual(run_demo(scenario)["mismatches"], 0)

    def test_top_one_cannot_reveal_a_duplicate(self):
        r = run_demo("ranking", "faulty", 1)
        self.assertEqual(r["mismatches"], 0)
        self.assertIsNone(r["first_failure"])

    def test_catalog_out_of_stock_and_restock(self):
        r = run_demo("catalog", "faulty")
        self.assertEqual(r["mismatches"], 68)
        failure = r["first_failure"]
        self.assertEqual(failure["action"], 21)
        self.assertEqual(failure["actual"][0], ["SKU01", 799, 0])
        self.assertEqual(failure["expected"][:2], [["SKU08", 1000, 3], ["SKU15", 1000, 5]])
        self.assertTrue(all(row[2] > 0 for row in failure["expected"]))
        self.assertEqual([s["ok"] for s in r["series"][19:22]], [True, False, True])

    def test_catalog_immediate_retries_replace_absolute_price_and_stock(self):
        change = ("SKU01", 799, 2)
        sold_out = ("SKU01", 799, 0)
        restock = ("SKU01", 825, 1)
        events = [("SKU01", 1100, 3), ("SKU02", 2000, 8),
                  change, change, sold_out, sold_out, restock, restock]
        for variant, rows in (("optimized", 13), ("alternative", 15), ("faulty", 15)):
            with self.subTest(variant=variant):
                r = _replay_catalog(events, limit=10, variant=variant)
                self.assertEqual(r["actions"], 8)
                self.assertEqual(r["baseline_mismatches"], 0)
                self.assertEqual(r["baseline"]["reads"], 21)
                self.assertEqual(r["baseline"]["rows_returned"], 26)
                self.assertEqual(r["candidate"]["reads"], 8)
                self.assertEqual(r["candidate"]["rows_returned"], rows)
                for side in ("baseline", "candidate"):
                    self.assertEqual(r[side]["writes"], 8)
                errors = [s["action"] for s in r["series"] if not s["ok"]]
                self.assertEqual(errors, [5, 6] if variant == "faulty" else [])

    def test_invalid_demo_inputs(self):
        for kwargs in ({"scenario": "other"}, {"variant": "other"}, {"limit": -1},
                       {"limit": 0}, {"limit": 2.5}, {"limit": "5"}, {"limit": True},
                       {"limit": 2**63}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                run_demo(**kwargs)


def prepare(connection):
    connection.execute("CREATE TABLE datos (valor TEXT)")
    connection.execute("INSERT INTO datos VALUES ('inicial')")


def append_event(db, event):
    db.write("INSERT INTO datos VALUES (:value)", {"value": event})
    return db.read("filas", "SELECT valor FROM datos ORDER BY rowid")


def expected(history):
    return [(v,) for v in ("inicial", *history)]


class InstrumentationTests(unittest.TestCase):
    def test_independent_databases_exclude_initialization(self):
        r = compare((str(i) for i in range(3)), prepare=prepare,
                    baseline=append_event, candidate=append_event, oracle=expected)
        self.assertEqual(r["actions"], 3)
        self.assertEqual((r["mismatches"], r["baseline_mismatches"]), (0, 0))
        for side in ("baseline", "candidate"):
            self.assertEqual((r[side]["reads"], r[side]["writes"]), (3, 3))
            self.assertEqual(r[side]["rows_returned"], 2 + 3 + 4)

    def test_default_report_omits_sql_parameters_and_results(self):
        secret = "valor_que_debe_quedar_fuera"

        def reverse(db, event):
            return list(reversed(append_event(db, event)))

        r = compare([secret], prepare=prepare, baseline=append_event, candidate=reverse,
                    oracle=expected)
        self.assertEqual(r["first_failure"]["action"], 1)
        self.assertFalse(r["series"][0]["ok"])
        encoded = json.dumps(r)
        for value in (secret, "inicial", "datos", "SELECT", "INSERT", ":value"):
            self.assertNotIn(value, encoded)

    def test_oracle_rejects_matching_wrong_answers(self):
        def both_wrong(db, event):
            return []

        r = compare(["a", "b"], prepare=prepare, baseline=both_wrong, candidate=both_wrong,
                    oracle=expected, include_examples=True)
        self.assertEqual((r["mismatches"], r["baseline_mismatches"]), (2, 2))
        self.assertEqual(r["first_failure"], {
            "action": 1, "expected": [["inicial"], ["a"]], "actual": [],
        })

    def test_failed_baseline_invalidates_comparison(self):
        r = compare(["b"], prepare=prepare, baseline=lambda db, e: [],
                    candidate=append_event, oracle=expected)
        self.assertEqual((r["baseline_mismatches"], r["mismatches"]), (1, 0))
        self.assertIsNone(r["first_failure"])
        self.assertFalse(r["series"][0]["ok"])

    def test_empty_series_reports_unknown_latency(self):
        r = compare([], prepare=prepare, baseline=append_event, candidate=append_event,
                    oracle=expected)
        self.assertEqual(r["actions"], 0)
        self.assertEqual(r["baseline"], {
            "writes": 0, "reads": 0, "rows_returned": 0, "p50_ms": None, "p95_ms": None,
        })
        self.assertEqual(r["baseline"], r["candidate"])
        self.assertEqual(r["series"], [])
        self.assertEqual(r["patterns"], [])

    def test_percentiles_use_nearest_rank_and_milliseconds(self):
        ticks = []
        now = 0
        for duration_ms in range(20, 0, -1):
            for _ in range(2):
                ticks.extend((now, now + duration_ms * 1_000_000))
                now = ticks[-1]
        with patch("verifaudit.perfcheck.engine.perf_counter_ns", side_effect=ticks):
            r = compare(map(str, range(20)), prepare=prepare, baseline=append_event,
                        candidate=append_event, oracle=expected)
        for side in ("baseline", "candidate"):
            self.assertEqual((r[side]["p50_ms"], r[side]["p95_ms"]), (10, 19))

    def test_patterns_report_per_action_peak_and_can_change_side(self):
        def lookup(db, event):
            for i in range(event):
                db.read("detalle", "SELECT ?", (i,))
            return []

        r = compare([3, 1, 4], prepare=prepare, baseline=lambda db, e: [],
                    candidate=lookup, oracle=lambda history: [])
        self.assertEqual(r["patterns"], [
            {"side": "candidate", "label": "detalle", "count": 8, "max_per_action": 4,
             "rows_returned": 8},
        ])

    def test_counts_select_results_before_python_filtering_including_empty_reads(self):
        def lookup(db, event):
            db.read("vacio", "SELECT valor FROM datos WHERE 0")
            db.read("suma", "SELECT count(*) FROM datos WHERE 0")
            rows = db.read("repetidos", "SELECT 1 UNION ALL SELECT 1")
            return rows[:1]

        r = compare([1, 2], prepare=prepare, baseline=lookup, candidate=lookup,
                    oracle=lambda history: [(1,)])
        self.assertEqual(r["mismatches"], 0)
        for side in ("baseline", "candidate"):
            self.assertEqual(r[side]["reads"], 6)
            self.assertEqual(r[side]["rows_returned"], 6)
            by_label = {p["label"]: p["rows_returned"]
                        for p in r["patterns"] if p["side"] == side}
            self.assertEqual(by_label, {"vacio": 0, "suma": 2, "repetidos": 4})

    def test_invalid_statements_and_unsafe_labels(self):
        for operation in (
            lambda db, e: db.read("SELECT valor FROM datos", "SELECT 1"),
            lambda db, e: db.read("filas", "DELETE FROM datos"),
            lambda db, e: db.write("SELECT 1"),
            lambda db, e: db.write("PRAGMA journal_mode"),
            lambda db, e: db.read("filas", ""),
        ):
            with self.subTest(operation=operation), self.assertRaises(ValueError):
                compare(["e"], prepare=prepare, baseline=append_event,
                        candidate=operation, oracle=expected)

    def test_sql_failure_is_not_a_successful_measurement(self):
        def broken(db, event):
            return db.read("filas", "SELECT * FROM inexistente")

        with self.assertRaises(sqlite3.OperationalError):
            compare(["e"], prepare=prepare, baseline=append_event,
                    candidate=broken, oracle=expected)


if __name__ == "__main__":
    unittest.main()
