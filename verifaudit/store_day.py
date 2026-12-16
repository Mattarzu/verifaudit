"""Replay fixed, synthetic store-day observations without running candidates."""
from __future__ import annotations

from datetime import datetime, timedelta
import json


# Local timestamp, date from the written policy, synthetic output, valid control.
# Keep the labels independent of both decisions so errors can be counted in
# either direction. These examples are authored data, not captured audit results.
_EXAMPLES = (
    # civil-day: a return before opening is assigned to the calendar day.
    ("2026-12-15T03:59:00", "2026-12-14", "2026-12-15", False),
    ("2026-12-15T03:59:59", "2026-12-14", "2026-12-15", False),
    ("2026-08-17T00:00:00", "2026-08-16", "2026-08-17", False),
    ("2024-02-29T02:30:00", "2024-02-28", "2024-02-29", False),
    # inclusive-end: the exact cutoff is incorrectly assigned to yesterday.
    ("2026-12-15T04:00:00", "2026-12-15", "2026-12-14", False),
    ("2025-01-01T04:00:00", "2025-01-01", "2024-12-31", False),
    ("2024-03-01T04:00:00", "2024-03-01", "2024-02-29", False),
    # month-clamp: decrementing the day number stops at 1.
    ("2024-03-01T03:59:00", "2024-02-29", "2024-03-01", False),
    ("2025-03-01T00:00:00", "2025-02-28", "2025-03-01", False),
    ("2026-01-01T01:45:00", "2025-12-31", "2026-01-01", False),
    # Valid controls on both sides, at the cutoff and across a year change.
    ("2026-12-16T03:59:59", "2026-12-15", "2026-12-15", True),
    ("2026-12-16T04:00:00", "2026-12-16", "2026-12-16", True),
    ("2026-12-15T04:00:01", "2026-12-15", "2026-12-15", True),
    ("2024-02-29T23:59:59", "2024-02-29", "2024-02-29", True),
    ("2025-01-01T00:00:00", "2024-12-31", "2024-12-31", True),
)


def _weak_accept(timestamp: str, actual: str) -> bool:
    """A plausible date still leaves the choice at the cutoff untested."""
    today = datetime.fromisoformat(timestamp).date()
    return actual in (today.isoformat(), (today - timedelta(days=1)).isoformat())


def evaluate() -> dict:
    """Compare two checks on the same observations, counting rows, not programs."""
    cases = []
    false_accepts_before = false_accepts_after = false_rejects_after = 0
    for timestamp, expected, actual, valid in _EXAMPLES:
        weak = _weak_accept(timestamp, actual)
        strict = actual == expected
        cases.append({
            "timestamp": timestamp,
            "expected": expected,
            "actual": actual,
            "weak_accept": weak,
            "strict_accept": strict,
        })
        false_accepts_before += int(weak and not valid)
        false_accepts_after += int(strict and not valid)
        false_rejects_after += int(not strict and valid)
    return {
        "cases": cases,
        "false_accepts_before": false_accepts_before,
        "false_accepts_after": false_accepts_after,
        "false_rejects_after": false_rejects_after,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
