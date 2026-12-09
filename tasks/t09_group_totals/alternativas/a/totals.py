def group_totals(entries):
    return {key: sum(v for k, v in entries if k == key) for key in sorted({k for k, _ in entries})}
