
from datetime import datetime
from zoneinfo import ZoneInfo


KENYA_TIMEZONE = ZoneInfo("Africa/Nairobi")


def format_kenya_time(timestamp):
    """Convert a stored UTC timestamp into Kenyan local time."""

    if not timestamp:
        return "Not available"

    utc_time = datetime.fromisoformat(timestamp)

    # Handle older timestamps that may not contain timezone information.
    if utc_time.tzinfo is None:
        utc_time = utc_time.replace(tzinfo=ZoneInfo("UTC"))

    kenya_time = utc_time.astimezone(KENYA_TIMEZONE)

    return kenya_time.strftime("%d-%m-%Y %H:%M:%S EAT")
