from sample import normalize


def test_negative():
    assert normalize(-4) == 0


def test_positive():
    assert normalize(3) == 3
