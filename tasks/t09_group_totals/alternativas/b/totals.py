def group_totals(entries):
    sums = {}
    for key, value in reversed(entries):
        sums[key] = value + sums.get(key, 0)
    return {key: sums[key] for key, _ in entries}
