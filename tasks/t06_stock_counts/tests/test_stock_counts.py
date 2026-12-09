from stock_counts import summarize


def test_contract():
    assert summarize([None, 0, 2, 2, 0, 5]) == {0: 2, 2: 2, 5: 1}
    assert summarize([]) == {}
    assert summarize([None, None]) == {}
