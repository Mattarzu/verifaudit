from datetime import datetime, time, timedelta


def business_day(timestamp: str) -> str:
    """The store day begins at 04:00:00 local time, inclusive."""
    local = datetime.fromisoformat(timestamp)
    day = local.date()
    if local.time() < time(4):
        day -= timedelta(days=1)
    return day.isoformat()
