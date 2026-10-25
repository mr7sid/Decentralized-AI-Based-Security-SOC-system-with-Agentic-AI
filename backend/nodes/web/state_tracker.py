from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock


# ---------------------------------------------------------
# WEB STATE TRACKER
# ---------------------------------------------------------

class WebStateTracker:
    """
    Keeps rolling 30-second request history per source IP.

    Tracks:
    - total requests in the last 30 seconds
    - failed requests in the last 30 seconds
    """

    def __init__(self, window_seconds=30):
        self.window = timedelta(seconds=window_seconds)
        self._lock = Lock()

        # Each IP gets a deque of recent request events.
        self.events = defaultdict(deque)

    def _parse_timestamp(self, timestamp_value):
        """
        Convert ISO timestamp string into a timezone-aware datetime.
        """

        if isinstance(timestamp_value, datetime):
            timestamp = timestamp_value

        else:
            timestamp_text = str(timestamp_value)

            # Handle timestamps ending in Z.
            if timestamp_text.endswith("Z"):
                timestamp_text = (
                    timestamp_text[:-1]
                    + "+00:00"
                )

            timestamp = datetime.fromisoformat(
                timestamp_text
            )

        # If no timezone was supplied, assume UTC.
        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp

    def _remove_expired_events(
        self,
        source_ip,
        current_time
    ):
        """
        Remove events older than the rolling window.
        """

        ip_events = self.events[source_ip]

        cutoff = current_time - self.window

        # Arrival order need not match timestamp order. An expired event can
        # be anywhere in the deque, not just at its left edge.
        self.events[source_ip] = deque(
            event for event in ip_events
            if event["timestamp"] >= cutoff
        )

    def update(
        self,
        source_ip,
        status_code,
        timestamp
    ):
        """
        Add the current request and return rolling counts.
        """

        event_time = self._parse_timestamp(
            timestamp
        )

        failed = (
            400 <= int(status_code) <= 599
        )

        # Replacing the filtered deque and appending must be atomic relative
        # to other requests so their updates cannot be lost.
        with self._lock:
            self.events[source_ip].append({
                "timestamp": event_time,
                "failed": failed
            })
            self._remove_expired_events(source_ip, event_time)

            # Keep later events for subsequent requests, but do not count
            # them inside a delayed event's [time - window, time] interval.
            ip_events = [
                event for event in self.events[source_ip]
                if event["timestamp"] <= event_time
            ]
            return {
                "Request_Count": len(ip_events),
                "Failed_Requests": sum(1 for event in ip_events if event["failed"])
            }


# Shared tracker instance.
web_state_tracker = WebStateTracker(
    window_seconds=30
)
