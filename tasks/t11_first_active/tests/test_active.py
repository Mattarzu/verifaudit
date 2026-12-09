from active import first_active


def test_first_in_input_order():
    assert first_active([("idle", False), ("first", True), ("later", True)]) == "first"


def test_no_match():
    assert first_active([("idle", False)]) is None
    assert first_active([]) is None
