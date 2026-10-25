"""Raw Web API validation; valid inputs retain existing model preprocessing."""

import math
from datetime import datetime
from ipaddress import ip_address


REQUIRED_FIELDS = ("source_ip", "method", "path", "status_code", "bytes", "timestamp")


def validate_web_event(event):
    """Reject malformed values without changing inputs or request history."""
    if not isinstance(event, dict):
        raise ValueError("Request body must be a JSON object.")
    missing = [name for name in REQUIRED_FIELDS if name not in event]
    if missing:
        raise ValueError(f"Missing web event fields: {missing}")

    for name in ("source_ip", "method", "path", "timestamp"):
        if not isinstance(event[name], str) or not event[name].strip():
            raise ValueError(f"{name} must be a non-empty string.")
    try:
        ip_address(event["source_ip"])
    except ValueError as error:
        raise ValueError("source_ip must be a valid IPv4 or IPv6 address.") from error

    for name in ("status_code", "bytes"):
        value = event[name]
        try:
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise ValueError
            number = int(value)
            if isinstance(value, float) and value != number:
                raise ValueError
            if not math.isfinite(number):
                raise ValueError
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"{name} must be a finite integer.") from error
        if name == "status_code" and not 100 <= number <= 599:
            raise ValueError("status_code must be between 100 and 599.")
        if name == "bytes" and number < 0:
            raise ValueError("bytes must be non-negative.")

    timestamp = event["timestamp"]
    if timestamp.endswith("Z"):
        timestamp = timestamp[:-1] + "+00:00"
    try:
        datetime.fromisoformat(timestamp)
    except ValueError as error:
        raise ValueError("timestamp must be a valid ISO-8601 timestamp string.") from error
