from datetime import datetime


def business_day(timestamp: str) -> str:
    return datetime.fromisoformat(timestamp).date().isoformat()
