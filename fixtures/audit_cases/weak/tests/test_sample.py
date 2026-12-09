"""Positive-only test: the incorrect absolute-value variant survives."""
from sample import normalize


def test_positive():
    assert normalize(3) == 3
