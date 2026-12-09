def batches(items, size):
    return [
        items[start : start + size] for start in range(0, len(items) - size + 1, size)
    ]
