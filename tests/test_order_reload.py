"""Verify the persistence experiment, its negative control and resource cleanup."""
import json
import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from verifaudit.performance import reload


class OrderReloadTests(unittest.TestCase):
    def setUp(self):
        self.opened = []
        connect = reload._connect

        def track(path):
            if self.opened:
                self.assert_closed(self.opened[-1][1])
            connection = connect(path)
            self.opened.append((path, connection))
            return connection

        tracker = patch.object(reload, "_connect", new=track)
        tracker.start()
        self.addCleanup(tracker.stop)

    def assert_closed(self, connection):
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")

    def tearDown(self):
        for path, connection in self.opened:
            self.assert_closed(connection)
            self.assertFalse(path.parent.exists())

    def test_order_must_survive_reopen_in_a_fresh_connection(self):
        inside = []
        count = reload._count

        def observe(db):
            inside.append(db.in_transaction)
            return count(db)

        with patch.object(reload, "_count", new=observe):
            result = reload.evaluate()
        self.assertEqual(inside, [True, False] * 4)
        self.assertEqual(len(self.opened), 8)
        paths = [path for path, _ in self.opened]
        self.assertEqual(len(set(paths)), 4)
        self.assertEqual(paths[::2], paths[1::2])
        self.assertEqual(json.loads(json.dumps(result)), {
            "order": "P-001",
            "expected": 1,
            "cases": [
                {"name": "baseline", "before": 1, "after": 1},
                {"name": "explicit", "before": 1, "after": 1},
                {"name": "context", "before": 1, "after": 1},
                {"name": "faulty", "before": 1, "after": 0},
            ],
            "audit": {"status": "sana", "findings": []},
        })

    def test_audit_responds_to_surviving_mutant_and_broken_valid_cases(self):
        for function, replacement, status, cause in (
            ("_faulty", reload._explicit, "hallazgos", "verificador_debil"),
            ("_context", reload._faulty, "hallazgos", "verificador_injusto"),
            ("_baseline", reload._faulty, "tarea_invalida", "referencia_falla"),
        ):
            with self.subTest(function=function), patch.object(reload, function, replacement):
                audit = reload.evaluate()["audit"]
                self.assertEqual(audit["status"], status)
                self.assertEqual(audit["findings"][0]["cause"], cause)

    def test_error_during_write_or_reopen_still_cleans_up(self):
        for stage in ("before", "after"):
            failure = sqlite3.OperationalError("synthetic error")
            answers = [failure] if stage == "before" else [1, failure]
            with self.subTest(stage=stage), patch.object(reload, "_count", side_effect=answers):
                with self.assertRaisesRegex(sqlite3.OperationalError, "synthetic error"):
                    reload.evaluate()
                self.assertFalse(self.opened[-1][0].parent.exists())


class TransactionModeTests(unittest.TestCase):
    def test_transaction_mode_is_pinned_across_python_versions(self):
        # Check both sqlite3 signatures independently of the installed Python.
        connect = Mock()
        driver = SimpleNamespace(connect=connect)
        with patch.object(reload, "sqlite3", driver):
            reload._connect(":memory:")
            connect.assert_called_once_with(":memory:", isolation_level=None)
            connect.reset_mock()
            driver.LEGACY_TRANSACTION_CONTROL = -1
            reload._connect(":memory:")
            connect.assert_called_once_with(":memory:", isolation_level=None, autocommit=-1)


if __name__ == "__main__":
    unittest.main()
