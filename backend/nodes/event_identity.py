"""IDs identify observations, never a hash of their security-event contents."""

from uuid import UUID, uuid4


def parse_event_id(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("event_id must be a UUID string or null.")
    try:
        return str(UUID(value))
    except ValueError as error:
        raise ValueError("event_id must be a UUID string or null.") from error


def new_event_id(event):
    return parse_event_id(event.get("event_id")) or str(uuid4())


def ensure_event_id(detection):
    """Mutate once before sending; resending this object retains its UUID."""
    detection["event_id"] = new_event_id(detection)
    return detection["event_id"]
