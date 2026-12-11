from discount_boundary import discount_percent


def test_contract():
    assert discount_percent(4) == 0
    assert discount_percent(6) == 10
