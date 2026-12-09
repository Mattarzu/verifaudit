def first_active(entries):
    return next((label for label, enabled in entries if enabled), None)
