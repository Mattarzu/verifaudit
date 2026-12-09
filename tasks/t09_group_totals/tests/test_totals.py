from totals import group_totals


def test_totals_force_an_unspecified_order():
    result = group_totals([("b", 2), ("a", 1), ("b", 3)])
    assert result == {"b": 5, "a": 1}
    assert list(result) == ["b", "a"]
