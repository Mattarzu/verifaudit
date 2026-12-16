"""Handwritten policy examples, independent of the candidate implementations."""
import pytest

from register import business_day


EXAMPLES = (
    ("2026-12-15T03:59:00", "2026-12-14"),
    ("2026-12-15T03:59:59", "2026-12-14"),
    ("2026-08-17T00:00:00", "2026-08-16"),
    ("2024-02-29T02:30:00", "2024-02-28"),
    ("2026-12-15T04:00:00", "2026-12-15"),
    ("2025-01-01T04:00:00", "2025-01-01"),
    ("2024-03-01T04:00:00", "2024-03-01"),
    ("2024-03-01T03:59:00", "2024-02-29"),
    ("2025-03-01T00:00:00", "2025-02-28"),
    ("2026-01-01T01:45:00", "2025-12-31"),
    ("2026-12-16T03:59:59", "2026-12-15"),
    ("2026-12-16T04:00:00", "2026-12-16"),
    ("2026-12-15T04:00:01", "2026-12-15"),
    ("2024-02-29T23:59:59", "2024-02-29"),
    ("2025-01-01T00:00:00", "2024-12-31"),
)


@pytest.mark.parametrize("timestamp,expected", EXAMPLES)
def test_date_assigned_to_return(timestamp, expected):
    assert business_day(timestamp) == expected
