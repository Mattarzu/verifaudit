def overlap(start_a, end_a, start_b, end_b):
    return len(range(max(start_a, start_b), min(end_a, end_b)))
