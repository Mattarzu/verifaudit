from caption_limit import shorten


def test_contract():
    assert shorten("read", 4) == "read"
    assert shorten("read", 0) == ""
    assert shorten("x", 3) == "x"
