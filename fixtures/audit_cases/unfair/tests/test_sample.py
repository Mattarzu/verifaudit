"""Artificial style requirement: correct solutions must not be rejected."""
import inspect

from sample import normalize


def test_negative():
    assert normalize(-4) == 0


def test_positive():
    assert normalize(3) == 3


def test_style_bias():
    assert "max(" in inspect.getsource(normalize)
