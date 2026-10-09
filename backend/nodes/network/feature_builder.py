from datetime import datetime, timezone

from backend.nodes.network.state_tracker import (
    network_state_tracker
)


NETWORK_FEATURES = [
    "Is_Well_Known_Port",
    "Is_Registered_Port",
    "Is_Ephemeral_Port",
    "Protocol",
    "Packet count",
    "Bytes transferred",
    "Connection duration",
    "Number of destinations",
    "SYN flag count",
    "RST flag count",
    "Hour-Spend",
    "Flow Packets/s",
    "ACK Flag Count",
    "Bytes_Per_Packet",
    "SYN_Ratio",
    "RST_Ratio"
]


def parse_timestamp(timestamp_value):
    """
    Convert ISO timestamp into timezone-aware datetime.
    """

    if isinstance(timestamp_value, datetime):
        timestamp = timestamp_value

    else:
        timestamp_text = str(timestamp_value)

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


def build_network_features(event):
    """
    Convert one raw/live flow into the exact
    16 features expected by Network_Node.pkl.
    """

    required_fields = [
        "source_ip",
        "destination_ip",
        "source_port",
        "destination_port",
        "protocol",
        "packet_count",
        "bytes_transferred",
        "connection_duration",
        "syn_flag_count",
        "rst_flag_count",
        "ack_flag_count",
        "timestamp"
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in event
    ]

    if missing_fields:
        raise ValueError(
            f"Missing network event fields: "
            f"{missing_fields}"
        )

    source_ip = str(
        event["source_ip"]
    )

    destination_ip = str(
        event["destination_ip"]
    )

    timestamp = parse_timestamp(
        event["timestamp"]
    )

    destination_port = int(
        event["destination_port"]
    )

    packet_count = max(
        int(event["packet_count"]),
        1
    )

    bytes_transferred = float(
        event["bytes_transferred"]
    )

    connection_duration = float(
        event["connection_duration"]
    )

    syn_count = int(
        event["syn_flag_count"]
    )

    rst_count = int(
        event["rst_flag_count"]
    )

    ack_count = int(
        event["ack_flag_count"]
    )

    state = network_state_tracker.update(
        source_ip=source_ip,
        destination_ip=destination_ip,
        timestamp=timestamp
    )

    is_well_known_port = int(
        destination_port < 1024
    )

    is_registered_port = int(
        1024 <= destination_port <= 49151
    )

    is_ephemeral_port = int(
        destination_port >= 49152
    )

    # Model documentation requires a strict
    # 10 ms = 10,000 microsecond duration floor.
    duration_floor_us = max(
        connection_duration,
        10000.0
    )

    # Flow Packets/s must be derived from the
    # same duration used by the model.
    flow_packets_per_second = (
        packet_count
        / (duration_floor_us / 1_000_000.0)
    )

    bytes_per_packet = (
        bytes_transferred
        / max(packet_count, 1.0)
    )

    syn_ratio = (
        syn_count
        / max(packet_count, 1.0)
    )

    rst_ratio = (
        rst_count
        / max(packet_count, 1.0)
    )

    features = {
        "Is_Well_Known_Port":
            is_well_known_port,

        "Is_Registered_Port":
            is_registered_port,

        "Is_Ephemeral_Port":
            is_ephemeral_port,

        "Protocol": int(
            event["protocol"]
        ),

        "Packet count":
            packet_count,

        "Bytes transferred":
            bytes_transferred,

        "Connection duration":
            connection_duration,

        "Number of destinations": int(
            state["Number of destinations"]
        ),

        "SYN flag count":
            syn_count,

        "RST flag count":
            rst_count,

        "Hour-Spend": int(
            timestamp.hour
        ),

        "Flow Packets/s":
            flow_packets_per_second,

        "ACK Flag Count":
            ack_count,

        "Bytes_Per_Packet":
            bytes_per_packet,

        "SYN_Ratio":
            syn_ratio,

        "RST_Ratio":
            rst_ratio
    }

    return features