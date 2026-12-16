from pack import cartons


def test_empty_shipment():
    assert cartons(0, 12) == 0


def test_full_cartons():
    assert cartons(24, 12) == 2


def test_partially_filled_carton():
    assert cartons(26, 12) == 3


def test_single_unit_after_a_full_carton_needs_a_second_carton():
    assert cartons(13, 12) == 2


def test_one_unit_needs_a_carton():
    assert cartons(1, 12) == 1


def test_exact_integer_arithmetic_beyond_float_precision():
    assert cartons(2**53 + 1, 2**53) == 2
