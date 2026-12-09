from tag_order import unique_tags


def test_contract():
    assert unique_tags(["pear", "apple", "pear"]) == ["pear", "apple"]
    assert unique_tags([]) == []
