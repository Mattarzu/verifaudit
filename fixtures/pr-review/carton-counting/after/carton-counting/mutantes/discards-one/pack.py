def cartons(units: int, capacity: int) -> int:
    """Return cartons needed for non-negative units and positive capacity."""
    complete, remainder = divmod(units, capacity)
    return complete + int(remainder > 1)
