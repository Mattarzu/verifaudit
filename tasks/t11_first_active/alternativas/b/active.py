def first_active(entries):
    matches = [label for label, enabled in entries if enabled]
    return matches[0] if matches else None
