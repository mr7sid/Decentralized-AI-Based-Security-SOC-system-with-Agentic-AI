"""Validate raw API events without changing model features or preprocessing."""

import math
from ipaddress import ip_address

from backend.nodes.network.feature_builder import parse_timestamp


REQUIRED_FIELDS = (
    "source_ip", "destination_ip", "source_port", "destination_port",
    "protocol", "packet_count", "bytes_transferred", "connection_duration",
    "syn_flag_count", "rst_flag_count", "ack_flag_count", "timestamp",
)


def validate_network_event(event):
    """Raise ValueError for malformed events before destination state changes.

    Existing numeric strings are accepted. Valid values are checked here but
    left untouched for the existing feature builder to convert as before.
    """
    if not isinstance(event, dict):
        raise ValueError("Request body must be a JSON object.")

    missing = [name for name in REQUIRED_FIELDS if name not in event]
    if missing:
        raise ValueError(f"Missing network event fields: {missing}")

    for name in ("source_ip", "destination_ip"):
        value = event[name]
        if not isinstance(value, str):
            raise ValueError(f"{name} must be a valid IPv4 or IPv6 address.")
        try:
            ip_address(value)
        except ValueError as error:
            raise ValueError(
                f"{name} must be a valid IPv4 or IPv6 address."
            ) from error

    for name in ("source_port", "destination_port", "protocol", "packet_count",
                 "syn_flag_count", "rst_flag_count", "ack_flag_count"):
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

        if number < 0:
            raise ValueError(f"{name} must be non-negative.")
        if name in ("source_port", "destination_port") and number > 65535:
            raise ValueError(f"{name} must be between 0 and 65535.")
        if name == "protocol" and number > 255:
            raise ValueError("protocol must be between 0 and 255.")

    for name in ("bytes_transferred", "connection_duration"):
        value = event[name]
        try:
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise ValueError
            number = float(value)
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"{name} must be a finite non-negative number.") from error
        if not math.isfinite(number) or number < 0:
            raise ValueError(f"{name} must be a finite non-negative number.")

    if not isinstance(event["timestamp"], str):
        raise ValueError("timestamp must be a valid ISO-8601 timestamp string.")
    try:
        parse_timestamp(event["timestamp"])
    except ValueError as error:
        raise ValueError("timestamp must be a valid ISO-8601 timestamp string.") from error
