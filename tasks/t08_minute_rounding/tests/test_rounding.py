from rounding import round_up


def test_exact_quarter_hours():
    assert [round_up(n) for n in (0, 15, 45)] == [0, 15, 45]
