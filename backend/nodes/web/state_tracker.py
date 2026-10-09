from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone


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

        while (
            ip_events
            and ip_events[0]["timestamp"] < cutoff
        ):
            ip_events.popleft()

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

        self._remove_expired_events(
            source_ip,
            event_time
        )

        failed = (
            400 <= int(status_code) <= 599
        )

        self.events[source_ip].append({
            "timestamp": event_time,
            "failed": failed
        })

        # Clean again so state is guaranteed
        # to contain only current-window events.
        self._remove_expired_events(
            source_ip,
            event_time
        )

        ip_events = self.events[source_ip]

        request_count = len(
            ip_events
        )

        failed_requests = sum(
            1
            for event in ip_events
            if event["failed"]
        )

        return {
            "Request_Count": request_count,
            "Failed_Requests": failed_requests
        }


# Shared tracker instance.
web_state_tracker = WebStateTracker(
    window_seconds=30
)