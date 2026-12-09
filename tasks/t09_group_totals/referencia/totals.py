def group_totals(entries):
    out = {}
    for key, value in entries:
        out[key] = out.get(key, 0) + value
    return out
