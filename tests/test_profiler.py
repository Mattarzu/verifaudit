"""Application SQLite profiling, using only anonymous in-memory fixtures."""

import json
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch

from verifaudit.performance import profiler
from verifaudit.performance.profiler import profile


def database():
    options = {}
    if hasattr(sqlite3, "LEGACY_TRANSACTION_CONTROL"):
        options["autocommit"] = sqlite3.LEGACY_TRANSACTION_CONTROL
    return sqlite3.connect(":memory:", isolation_level=None, **options)


class ProfilerTests(unittest.TestCase):
    def setUp(self):
        self.db = database()
        self.addCleanup(self.db.close)
        self.db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)")
        self.db.executemany("INSERT INTO items VALUES (?, ?)", [(1, "A"), (2, "B"), (3, "C")])

    def assert_balanced(self, result):
        self.assertEqual(json.loads(json.dumps(result, allow_nan=False)), result)
        self.assertEqual(result["statements"], sum(result[k] for k in
                                                   ("reads", "writes", "transactions", "other")))
        self.assertEqual(result["statements"], result["omitted"] +
                         sum(row["count"] for row in result["patterns"]))
        for row in result["patterns"]:
            self.assertEqual(set(row), {"fingerprint", "kind", "count"})
            self.assertRegex(row["fingerprint"], r"^Q[0-9]{2,3}$")

    def test_application_call_and_equivalent_batch(self):
        db = self.db
        with profile(db) as first:
            ids = db.execute("SELECT id FROM items ORDER BY id").fetchall()
            old = [db.execute("SELECT label FROM items WHERE id=?", key).fetchone()
                   for key in ids]
        with profile(db) as second:
            new = db.execute("SELECT label FROM items ORDER BY id").fetchall()
        self.assertEqual(old, new)
        r, s = first.summary(), second.summary()
        self.assert_balanced(r)
        self.assert_balanced(s)
        self.assertEqual((r["reads"], s["reads"]), (4, 1))
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["patterns"], [
            {"fingerprint": "Q01", "kind": "read", "count": 1},
            {"fingerprint": "Q02", "kind": "read", "count": 3},
        ])
        self.assertIn("Q02", r["recommendations"][0])
        self.assertIn("3 de 4", r["recommendations"][0])
        self.assertIn("por fila", r["recommendations"][0])
        self.assertTrue(any("paginación" in note for note in s["recommendations"]))
        self.assertFalse(any("por fila" in note for note in s["recommendations"]))

    def test_no_sql_values_quoted_names_comments_or_digests_survive(self):
        db = self.db
        db.execute('CREATE TABLE "privado456" ("columna_a_ocultar" TEXT)')
        with profile(db) as r:
            for value in ("dato_ficticio_'\n/**/; --", b"dato_ficticio", 234546765,
                          -11010101, 5.1e-18, None):
                db.execute('/* privado456 */ SELECT "columna_a_ocultar" FROM "privado456" '
                           'WHERE "columna_a_ocultar" = :parametro', {"parametro": value}).fetchall()
        summary = r.summary()
        self.assert_balanced(summary)
        self.assertEqual([p["count"] for p in summary["patterns"]], [6])
        for text in [json.dumps(summary), repr(vars(r))]:
            for term in ["privado456", "columna_a_ocultar", "dato_ficticio", "234546765",
                         "11010101", "SELECT", "parametro", "WHERE", b"dato_ficticio".hex()]:
                self.assertNotIn(term, text)
        self.assertEqual(set(vars(r)), {"_result"})

    def test_sql_spelling_does_not_merge_distinct_projections(self):
        variants = [
            " -- test\nselect id FROM items WHERE id=10;",
            "/*a*/ SELECT ID from items where id = +0xff",
            "SELECT id FROM items /* b */ WHERE id = -2e+3",
            "SELECT id FROM items WHERE id = 'a''b'",
            "SELECT id FROM items WHERE id = x'4242'",
            "SELECT label FROM items WHERE id = 10",
            "SELECT id FROM items WHERE id > 10",
        ]
        with profile(self.db) as r:
            for statement in variants:
                self.db.execute(statement).fetchall()
        self.assertEqual([row["count"] for row in r.summary()["patterns"]], [5, 1, 1])

    def test_repetitions_short_of_alert_and_aggregate(self):
        with profile(self.db) as report:
            for _ in range(2):
                self.db.execute("SELECT count(*) FROM items").fetchone()
                self.db.execute("SELECT label FROM items ORDER BY id LIMIT 1").fetchall()
        self.assertEqual(report.summary()["recommendations"], [])

    def test_repeated_patterns_share_one_actionable_recommendation(self):
        with profile(self.db) as report:
            self.db.execute("SELECT 1")
            for i in range(3):
                self.db.execute("SELECT label FROM items WHERE id=?", (i,))
                self.db.execute("SELECT id FROM items WHERE label=?", (str(i),))
                self.db.execute("SELECT label FROM items WHERE id=?", (i + 1,))
        notes = report.summary()["recommendations"]
        self.assertEqual(len(notes), 1)
        self.assertIn("Q02 (6) y Q03 (3)", notes[0])
        self.assertIn("9 de 10", notes[0])
        self.assertIn("si se hacen consultas por fila", notes[0])

    def test_outer_command_in_nested_ctes_and_values(self):
        with profile(self.db) as report:
            self.db.execute('WITH "UPDATE" AS (SELECT 1 AS p), '
                            's(x) AS (SELECT (SELECT p FROM "UPDATE")) SELECT x FROM s').fetchall()
            self.db.execute("WITH RECURSIVE s(x) AS (VALUES(1) UNION ALL "
                            "SELECT x+1 FROM s WHERE x<3) UPDATE items "
                            "SET label = 'new' WHERE id IN (SELECT x FROM s)")
            self.db.execute("WITH s(x) AS (SELECT 1) DELETE FROM items WHERE id IN (SELECT x FROM s)")
            self.db.execute("VALUES (1), (2)").fetchall()
            self.db.execute("PRAGMA user_version").fetchone()
        r = report.summary()
        self.assert_balanced(r)
        self.assertEqual((r["reads"], r["writes"], r["other"]), (2, 2, 1))
        self.assertEqual(r["transactions"], 0)

    def test_dml_transaction_events_and_rollback_belong_to_caller(self):
        with profile(self.db) as report:
            self.db.execute("BEGIN")
            self.db.executemany("UPDATE items SET label=? WHERE id=?", [("Z", n) for n in (1, 2, 3)])
            self.db.execute("SAVEPOINT test")
            self.db.execute("REPLACE INTO items VALUES(2, 'Y')")
            self.db.execute("ROLLBACK TO test")
            self.db.execute("RELEASE test")
            self.db.execute("ROLLBACK")
        r = report.summary()
        self.assert_balanced(r)
        self.assertEqual((r["writes"], r["transactions"], r["reads"]), (4, 5, 0))
        self.assertTrue(any("3 escrituras" in note for note in r["recommendations"]))
        self.assertEqual(self.db.execute("SELECT label FROM items ORDER BY id").fetchall(),
                         [("A",), ("B",), ("C",)])

    def test_preserves_open_transaction_and_only_traces_the_given_block(self):
        self.db.execute("BEGIN")
        self.db.execute("DELETE FROM items")
        with profile(self.db) as report:
            self.assertEqual(self.db.execute("SELECT id FROM items").fetchall(), [])
        self.assertTrue(self.db.in_transaction)
        self.db.execute("ROLLBACK")
        self.assertEqual(self.db.execute("SELECT count(*) FROM items").fetchone(), (3,))
        self.assertEqual(report.summary()["statements"], 1)

    def test_profile_itself_never_issues_sql(self):
        seen = []
        def authorize(*args):
            seen.append(args[0])
            return sqlite3.SQLITE_OK
        self.db.set_authorizer(authorize)
        with profile(self.db) as r:
            with self.assertRaises(RuntimeError):
                r.summary()
        self.assertEqual(seen, [])
        result = r.summary()
        self.assertEqual((result["status"], result["statements"]), ("empty", 0))
        self.assertTrue(result["recommendations"])
        self.assert_balanced(result)

    def test_calls_on_independent_connections_and_nested_guard(self):
        with closing(database()) as other:
            with profile(self.db) as outer:
                self.db.execute("SELECT 1")
                with self.assertRaises(RuntimeError):
                    with profile(self.db):
                        self.fail("Should not replace the active profiler")
                with profile(other) as inner:
                    self.db.execute("SELECT 2")
                    other.execute("SELECT 3")
        self.assertEqual((outer.summary()["reads"], inner.summary()["reads"]), (2, 1))

    def test_exception_sanitized_and_connection_reusable(self):
        with self.assertRaisesRegex(LookupError, "private_diagnostic"):
            with profile(self.db) as first:
                self.db.execute("SELECT 1")
                raise LookupError("private_diagnostic")
        with profile(self.db) as second:
            self.db.execute("SELECT 2")
        self.assertEqual(first.summary()["status"], "failed")
        self.assertNotIn("private_diagnostic", json.dumps(first.summary()))
        self.assertEqual(second.summary()["status"], "ok")
        self.assertEqual(first.summary()["reads"], 1)

    def test_sqlite_error_is_not_reported_as_completed(self):
        with self.assertRaises(sqlite3.OperationalError):
            with profile(self.db) as r:
                self.db.execute("SELECT * FROM absent_secret")
        self.assertEqual(r.summary()["status"], "failed")
        self.assertNotIn("absent_secret", repr(vars(r)))

    def test_closed_connection_does_not_mask_application_exception(self):
        with self.assertRaisesRegex(ValueError, "test"):
            with profile(self.db) as report:
                self.db.close()
                raise ValueError("test")
        self.assertEqual(report.summary()["status"], "failed")

    def test_connection_closed_early_and_invalid_inputs(self):
        with self.assertRaises(TypeError):
            with profile(None):
                self.fail()
        with profile(self.db) as r:
            self.db.close()
        self.assertEqual(r.summary()["status"], "partial")
        for _ in range(2):
            with self.assertRaises(sqlite3.ProgrammingError):
                with profile(self.db):
                    self.fail()

    def test_timing_and_independent_snapshots(self):
        with patch.object(profiler, "perf_counter_ns", side_effect=(1_000_000, 3_500_000)):
            with profile(self.db) as report:
                self.db.execute("SELECT 1")
        snap = report.summary()
        snap["patterns"][0]["count"] = 4400
        snap["recommendations"].append("noise")
        self.assertEqual(report.summary()["duration_ms"], 2.5)
        self.assertEqual(report.summary()["patterns"][0]["count"], 1)
        self.assertEqual(report.summary()["recommendations"], [])

    def test_resource_limits_preserve_counts_and_bound_output(self):
        with profile(self.db) as report:
            for i in range(133):
                self.db.execute(f"SELECT 1 AS x{i}").fetchone()
            self.db.execute("SELECT 2 AS x0").fetchone()
            self.db.execute("SELECT ?", ("a" * 65536,)).fetchone()
            self.db.execute("SELECT " + ",".join("1" for _ in range(300))).fetchone()
        r = report.summary()
        self.assert_balanced(r)
        self.assertEqual((r["statements"], r["omitted"], r["other"]), (136, 7, 2))
        self.assertEqual((r["status"], len(r["patterns"])), ("partial", 128))
        self.assertEqual(r["patterns"][0]["count"], 2)
        self.assertIn("7 eventos", r["recommendations"][0])

    def test_trace_failure_remains_visible_and_never_changes_query_output(self):
        with patch.object(profiler, "_shape", side_effect=ValueError("private-marker")):
            with profile(self.db) as r:
                self.assertEqual(self.db.execute("SELECT 9").fetchone(), (9,))
        result = r.summary()
        self.assert_balanced(result)
        self.assertEqual((result["statements"], result["omitted"], result["status"]),
                         (1, 1, "partial"))
        self.assertNotIn("private-marker", repr(vars(r)))


if __name__ == "__main__":
    unittest.main()
