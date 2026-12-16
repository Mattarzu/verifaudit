"""Separate checks for the fixed replay and the sandboxed task."""
import ast
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from verifaudit import store_day
from verifaudit.__main__ import check
from verifaudit.audit import audit_task
from verifaudit.runner import _preflight


TASK = Path(__file__).resolve().parents[1] / "fixtures" / "performance" / "store-day"


def test_replay_counts_observations_and_preserves_valid_returns():
    report = store_day.evaluate()
    rows = report.pop("cases")
    assert report == {
        "false_accepts_before": 10,
        "false_accepts_after": 0,
        "false_rejects_after": 0,
    }
    assert len(rows) == len({row["timestamp"] for row in rows}) == 15
    assert sum(row["strict_accept"] for row in rows) == 5
    for row in rows:
        shifted = datetime.fromisoformat(row["timestamp"]) - timedelta(hours=4)
        assert row["expected"] == shifted.date().isoformat()
        assert row["weak_accept"] is True
        assert row["strict_accept"] is (row["expected"] == row["actual"])


def test_replay_exposes_cutoff_and_rollover_errors():
    rows = {row["timestamp"]: row for row in store_day.evaluate()["cases"]}
    assert rows["2026-12-15T03:59:00"] == {
        "timestamp": "2026-12-15T03:59:00", "expected": "2026-12-14",
        "actual": "2026-12-15", "weak_accept": True, "strict_accept": False,
    }
    assert rows["2026-12-15T04:00:00"]["strict_accept"] is False
    assert rows["2026-12-16T04:00:00"]["strict_accept"] is True
    assert rows["2026-12-15T04:00:01"]["strict_accept"] is True
    assert rows["2024-03-01T03:59:00"]["expected"] == "2024-02-29"
    assert rows["2025-03-01T00:00:00"]["expected"] == "2025-02-28"
    assert rows["2026-01-01T01:45:00"]["expected"] == "2025-12-31"


def test_replay_counts_mistakes_if_the_answer_key_is_corrupted(monkeypatch):
    # Both rows have intentionally wrong expected dates. The independent
    # control labels should still expose the two opposite classification errors.
    monkeypatch.setattr(store_day, "_EXAMPLES", (
        ("2026-12-15T03:59:00", "2026-12-15", "2026-12-15", False),
        ("2026-12-15T04:00:00", "2026-12-14", "2026-12-15", True),
        ("2026-12-15T04:00:01", "2026-12-15", "2026-12-13", False),
    ))
    report = store_day.evaluate()
    assert report["cases"][-1]["weak_accept"] is False
    assert report["false_accepts_before"] == 1
    assert report["false_accepts_after"] == 1
    assert report["false_rejects_after"] == 1


def test_fixture_matches_replay_without_importing_candidates():
    assert check(TASK) == ("store-day", 3, 2)
    # Inspect only the literal policy table. Importing the test file would
    # also load a candidate, which belongs exclusively in the sandbox.
    source = (TASK / "tests" / "test_register.py").read_text(encoding="utf-8")
    (table,) = [
        ast.literal_eval(node.value) for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "EXAMPLES" for t in node.targets)
    ]
    rows = store_day.evaluate()["cases"]
    assert sorted(table) == sorted((row["timestamp"], row["expected"]) for row in rows)


def test_store_day_audit_in_sandbox():
    if not _preflight(5):
        pytest.skip("Bubblewrap or sandbox pytest unavailable")
    result = audit_task(TASK, repetitions=2)
    assert result.status == "sana"
    assert {candidate.name: candidate.status for candidate in result.candidates} == {
        "referencia": "pass", "ordinal": "pass", "subtract-hours": "pass",
        "civil-day": "fail", "inclusive-end": "fail", "month-clamp": "fail",
    }
    assert all(candidate.reason == "test_assertion"
               for candidate in result.candidates if candidate.category == "mutantes")
