def batches(items, size):
    from itertools import islice

    source = iter(items)
    return list(iter(lambda: list(islice(source, size)), []))
