def first_active(entries):
    for label, enabled in entries:
        if enabled:
            return label
    return None
