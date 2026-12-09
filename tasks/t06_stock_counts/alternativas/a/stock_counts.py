def summarize(readings):
    counts = {}
    for reading in readings:
        if reading is not None:
            counts[reading] = counts.get(reading, 0) + 1
    return counts
