from unittest.mock import patch

import pack
from pack import cartons


def test_empty_shipment():
    assert cartons(0, 12) == 0


def test_full_cartons():
    assert cartons(24, 12) == 2


def test_partially_filled_carton():
    assert cartons(26, 12) == 3


def test_uses_one_divmod():
    # Preserves the existing helper choice instead of testing a requirement.
    with patch.object(pack, "divmod", wraps=divmod, create=True) as split:
        assert cartons(24, 12) == 2
    split.assert_called_once_with(24, 12)
