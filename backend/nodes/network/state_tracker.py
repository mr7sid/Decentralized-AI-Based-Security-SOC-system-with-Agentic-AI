from collections import defaultdict
from datetime import datetime, timezone


class NetworkStateTracker:
    """
    Track cumulative unique destination IPs
    contacted by each source IP.

    This matches the Network model training:
    Number of destinations = cumulative distinct
    destinations per source IP.
    """

    def __init__(self):
        self.destinations_by_source = defaultdict(set)

    def _parse_timestamp(
        self,
        timestamp_value
    ):
        """
        Parse timestamp for compatibility with
        live network events.
        """

        if isinstance(
            timestamp_value,
            datetime
        ):
            timestamp = timestamp_value

        else:
            timestamp_text = str(
                timestamp_value
            )

            if timestamp_text.endswith("Z"):
                timestamp_text = (
                    timestamp_text[:-1]
                    + "+00:00"
                )

            timestamp = datetime.fromisoformat(
                timestamp_text
            )

        if timestamp.tzinfo is None:
            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp

    def update(
        self,
        source_ip,
        destination_ip,
        timestamp
    ):
        """
        Add the destination to the source IP's
        cumulative destination set.
        """

        self._parse_timestamp(timestamp)

        self.destinations_by_source[
            source_ip
        ].add(
            destination_ip
        )

        return {
            "Number of destinations": len(
                self.destinations_by_source[
                    source_ip
                ]
            )
        }


network_state_tracker = NetworkStateTracker()