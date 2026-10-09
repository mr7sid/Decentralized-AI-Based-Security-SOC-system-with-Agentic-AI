from collections import defaultdict
from datetime import datetime, timezone
import threading
import time

import requests
from scapy.all import sniff, IP, TCP, UDP


NETWORK_NODE_URL = (
    "http://127.0.0.1:5004/api/network-event"
)

FLOW_TIMEOUT_SECONDS = 10


class FlowCollector:
    """
    Capture packets and aggregate them into
    bidirectional network flows.

    Forward and reverse packets belonging to
    the same connection are grouped together.
    """

    def __init__(self):
        self.flows = defaultdict(dict)
        self.lock = threading.Lock()

    # -----------------------------------------------------
    # EXTRACT PACKET ENDPOINT INFORMATION
    # -----------------------------------------------------

    def _extract_packet_info(self, packet):

        if IP not in packet:
            return None

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        if TCP in packet:

            source_port = int(
                packet[TCP].sport
            )

            destination_port = int(
                packet[TCP].dport
            )

            protocol = 6

        elif UDP in packet:

            source_port = int(
                packet[UDP].sport
            )

            destination_port = int(
                packet[UDP].dport
            )

            protocol = 17

        else:
            return None

        return {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_port": source_port,
            "destination_port": destination_port,
            "protocol": protocol
        }

    # -----------------------------------------------------
    # BIDIRECTIONAL FLOW KEY
    # -----------------------------------------------------

    def _build_flow_key(self, packet_info):
        """
        Normalize both directions of a connection
        into the same flow key.

        Example:

        A:50000 -> B:443
        B:443   -> A:50000

        both generate the same key.
        """

        endpoint_a = (
            packet_info["source_ip"],
            packet_info["source_port"]
        )

        endpoint_b = (
            packet_info["destination_ip"],
            packet_info["destination_port"]
        )

        if endpoint_a <= endpoint_b:

            return (
                endpoint_a,
                endpoint_b,
                packet_info["protocol"]
            )

        return (
            endpoint_b,
            endpoint_a,
            packet_info["protocol"]
        )

    # -----------------------------------------------------
    # PROCESS PACKET
    # -----------------------------------------------------

    def process_packet(self, packet):

        packet_info = (
            self._extract_packet_info(
                packet
            )
        )

        if packet_info is None:
            return

        flow_key = self._build_flow_key(
            packet_info
        )

        now = time.time()

        with self.lock:

            # First packet determines the original
            # source/destination orientation.
            if flow_key not in self.flows:

                self.flows[flow_key] = {

                    "source_ip": (
                        packet_info[
                            "source_ip"
                        ]
                    ),

                    "destination_ip": (
                        packet_info[
                            "destination_ip"
                        ]
                    ),

                    "source_port": (
                        packet_info[
                            "source_port"
                        ]
                    ),

                    "destination_port": (
                        packet_info[
                            "destination_port"
                        ]
                    ),

                    "protocol": (
                        packet_info[
                            "protocol"
                        ]
                    ),

                    "packet_count": 0,

                    "bytes_transferred": 0,

                    "syn_flag_count": 0,

                    "rst_flag_count": 0,

                    "ack_flag_count": 0,

                    "start_time": now,

                    "last_seen": now
                }

            flow = self.flows[
                flow_key
            ]

            # Total packets from BOTH directions.
            flow["packet_count"] += 1

            # Total bytes from BOTH directions.
            flow["bytes_transferred"] += (
                len(packet)
            )

            flow["last_seen"] = now

            # TCP-specific flag counters.
            if TCP in packet:

                flags = packet[TCP].flags

                if flags.S:
                    flow[
                        "syn_flag_count"
                    ] += 1

                if flags.R:
                    flow[
                        "rst_flag_count"
                    ] += 1

                if flags.A:
                    flow[
                        "ack_flag_count"
                    ] += 1

    # -----------------------------------------------------
    # SEND COMPLETED FLOW
    # -----------------------------------------------------

    def send_flow(self, flow):

        duration_seconds = (
            flow["last_seen"]
            - flow["start_time"]
        )

        # Avoid division by zero.
        if duration_seconds <= 0:
            duration_seconds = 0.001

        # CICFlowMeter-style Flow Duration is
        # represented in microseconds.
        duration_microseconds = (
            duration_seconds
            * 1_000_000
        )

        # Flow Packets/s must still use seconds.
        flow_packets_per_second = (
            flow["packet_count"]
            / duration_seconds
        )

        event = {

            "source_ip": (
                flow["source_ip"]
            ),

            "destination_ip": (
                flow["destination_ip"]
            ),

            "source_port": (
                flow["source_port"]
            ),

            "destination_port": (
                flow["destination_port"]
            ),

            "protocol": (
                flow["protocol"]
            ),

            "packet_count": (
                flow["packet_count"]
            ),

            "bytes_transferred": (
                flow["bytes_transferred"]
            ),

            # IMPORTANT:
            # sent in microseconds to better match
            # CICFlowMeter training representation.
            "connection_duration": (
                duration_microseconds
            ),

            "syn_flag_count": (
                flow["syn_flag_count"]
            ),

            "rst_flag_count": (
                flow["rst_flag_count"]
            ),

            "flow_packets_per_second": (
                flow_packets_per_second
            ),

            "ack_flag_count": (
                flow["ack_flag_count"]
            ),

            "timestamp": (
                datetime.now(
                    timezone.utc
                ).isoformat()
            )
        }

        try:

            response = requests.post(
                NETWORK_NODE_URL,
                json=event,
                timeout=5
            )

            print(
                "\nFlow sent to Network Node"
            )

            print(
                "---------------------------"
            )

            print(
                f"{flow['source_ip']}:"
                f"{flow['source_port']}"
                f" <-> "
                f"{flow['destination_ip']}:"
                f"{flow['destination_port']}"
            )

            print(
                f"Protocol: "
                f"{flow['protocol']}"
            )

            print(
                f"Packets: "
                f"{flow['packet_count']}"
            )

            print(
                f"Bytes: "
                f"{flow['bytes_transferred']}"
            )

            print(
                f"Duration: "
                f"{round(duration_seconds, 4)} sec"
            )

            print(
                f"Duration for model: "
                f"{round(duration_microseconds, 2)} us"
            )

            print(
                f"SYN: "
                f"{flow['syn_flag_count']}"
            )

            print(
                f"RST: "
                f"{flow['rst_flag_count']}"
            )

            print(
                f"ACK: "
                f"{flow['ack_flag_count']}"
            )

            print(
                f"Packets/s: "
                f"{round(flow_packets_per_second, 4)}"
            )

            print(
                f"HTTP Status: "
                f"{response.status_code}"
            )

            if response.status_code in [
                200,
                201
            ]:

                try:

                    result = (
                        response.json()
                    )

                    detection = (
                        result.get(
                            "detection",
                            {}
                        )
                    )

                    features = (
                        result.get(
                            "features",
                            {}
                        )
                    )

                    print(
                        f"Destinations: "
                        f"{features.get('Number of destinations')}"
                    )

                    print(
                        f"Prediction: "
                        f"{detection.get('prediction')}"
                    )

                    print(
                        f"Risk Score: "
                        f"{detection.get('risk_score')}"
                    )

                    print(
                        f"Rules: "
                        f"{detection.get('triggered_rules')}"
                    )

                except ValueError:

                    print(
                        "Network Node returned "
                        "non-JSON response."
                    )

            else:

                print(
                    response.text
                )

        except requests.RequestException as error:

            print(
                "\nCould not send flow "
                f"to Network Node: {error}"
            )

    # -----------------------------------------------------
    # FLOW EXPIRY
    # -----------------------------------------------------

    def cleanup_loop(self):

        while True:

            time.sleep(1)

            now = time.time()

            expired_flows = []

            with self.lock:

                for (
                    flow_key,
                    flow
                ) in list(
                    self.flows.items()
                ):

                    idle_time = (
                        now
                        - flow["last_seen"]
                    )

                    if (
                        idle_time
                        >= FLOW_TIMEOUT_SECONDS
                    ):

                        expired_flows.append(
                            flow
                        )

                        del self.flows[
                            flow_key
                        ]

            # Send outside the lock.
            for flow in expired_flows:

                self.send_flow(
                    flow
                )

    # -----------------------------------------------------
    # START COLLECTOR
    # -----------------------------------------------------

    def start(self):

        print(
            "Live Network Collector started."
        )

        print(
            "Capturing bidirectional "
            "TCP/UDP flows..."
        )

        print(
            f"Flow idle timeout: "
            f"{FLOW_TIMEOUT_SECONDS} seconds"
        )

        cleanup_thread = threading.Thread(
            target=self.cleanup_loop,
            daemon=True
        )

        cleanup_thread.start()

        sniff(
            prn=self.process_packet,
            store=False,
            filter="ip and (tcp or udp)"
        )


if __name__ == "__main__":

    collector = FlowCollector()

    collector.start()