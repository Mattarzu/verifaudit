def cartons(units: int, capacity: int) -> int:
    """Return cartons needed for non-negative units and positive capacity."""
    return -(-units // capacity)
