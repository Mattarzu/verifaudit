def cartons(units: int, capacity: int) -> int:
    """Return cartons needed for non-negative units and positive capacity."""
    if units == 0:
        return 0
    return 1 + (units - 1) // capacity
