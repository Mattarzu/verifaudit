def batches(items, size):
    grouped = []
    for index, item in enumerate(items):
        if index % size == 0:
            grouped.append([])
        grouped[-1].append(item)
    return grouped
