from batching import batches


def test_contract():
    assert batches(["a", "b", "c"], 2) == [["a", "b"], ["c"]]
    assert batches(["a", "b"], 2) == [["a", "b"]]
    assert batches([], 2) == []
    assert batches(["a"], 3) == [["a"]]
