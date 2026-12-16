from datetime import datetime


def business_day(timestamp: str) -> str:
    local = datetime.fromisoformat(timestamp)
    day = local.date()
    if local.hour < 4:
        day = day.replace(day=max(1, day.day - 1))
    return day.isoformat()
