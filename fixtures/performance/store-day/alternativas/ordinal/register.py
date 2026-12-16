from datetime import date


def business_day(timestamp: str) -> str:
    calendar, clock = timestamp.split("T")
    if clock >= "04:00:00":
        return calendar
    ordinal = date.fromisoformat(calendar).toordinal()
    return date.fromordinal(ordinal - 1).isoformat()
