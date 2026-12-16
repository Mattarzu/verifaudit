from datetime import datetime, timedelta


def business_day(timestamp: str) -> str:
    shifted = datetime.fromisoformat(timestamp) - timedelta(hours=4)
    return shifted.date().isoformat()
