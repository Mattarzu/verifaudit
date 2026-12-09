from slot_overlap import overlap


def test_contract():
    assert overlap(2, 6, 4, 8) == 2
    assert overlap(0, 3, 3, 8) == 0
    assert overlap(0, 2, 5, 8) == 0
    assert overlap(3, 5, 0, 9) == 2
    assert overlap(3, 3, 1, 9) == 0
