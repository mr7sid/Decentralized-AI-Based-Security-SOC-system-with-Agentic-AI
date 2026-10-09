def evaluate_network_rules(
    features
):
    """
    Evaluate redesigned Network behavioral rules.
    """

    triggered_rules = []

    packet_count = int(
        features["Packet count"]
    )

    syn_count = int(
        features["SYN flag count"]
    )

    rst_count = int(
        features["RST flag count"]
    )

    destinations = int(
        features["Number of destinations"]
    )

    connection_duration_us = float(
        features["Connection duration"]
    )

    syn_ratio = float(
        features["SYN_Ratio"]
    )

    rst_ratio = float(
        features["RST_Ratio"]
    )

    # Convert microseconds to seconds
    connection_duration_seconds = (
        connection_duration_us
        / 1_000_000.0
    )

    # -----------------------------------------------------
    # N3 - RST BURST
    # -----------------------------------------------------

    if (
        (
            packet_count > 15
            and rst_count >= 5
            and rst_ratio > 0.30
        )
        or
        rst_count >= 10
    ):
        triggered_rules.append(
            "N3_RST_BURST"
        )

    # -----------------------------------------------------
    # N3 - SYN FLOOD
    # -----------------------------------------------------

    if (
        syn_count >= 10
        and syn_ratio > 0.40
    ):
        triggered_rules.append(
            "N3_SYN_FLOOD"
        )

    # -----------------------------------------------------
    # N3 - PORT SCAN SUSPECTED
    # -----------------------------------------------------

    if (
        destinations > 30
        and connection_duration_seconds < 10.0
    ):
        triggered_rules.append(
            "N3_PORT_SCAN_SUSPECTED"
        )

    return triggered_rules