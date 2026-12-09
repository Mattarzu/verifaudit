def summarize(readings):
    from collections import Counter

    return dict(Counter(reading for reading in readings if reading is not None))
