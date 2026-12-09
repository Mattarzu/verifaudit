from labels import label_lengths


def test_length_of_every_label_in_order():
    assert label_lengths(["", "día", "sol de mayo"]) == [0, 3, 11]
    assert label_lengths([]) == []
