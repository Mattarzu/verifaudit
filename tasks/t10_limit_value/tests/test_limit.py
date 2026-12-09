from limit import clamp


def test_outside_and_inside():
    assert [clamp(n, 3, 8) for n in (2, 3, 5, 8, 9)] == [3, 3, 5, 8, 8]
    assert clamp(-8, -1, -1) == -1
