from datetime import datetime, time, timedelta


def business_day(timestamp: str) -> str:
    local = datetime.fromisoformat(timestamp)
    day = local.date()
    if local.time() <= time(4):
        day -= timedelta(days=1)
    return day.isoformat()
