import numpy as np
from backend.nodes.event_identity import new_event_id
from backend.agent.ingestion_identity import accept_node_context, sign_detection

from flask import (
    Flask,
    jsonify,
    request
)

from backend.nodes.network.feature_builder import (
    build_network_features
)

from backend.nodes.network.model import (
    predict_network_features
)

from backend.nodes.network.rules import (
    evaluate_network_rules
)

from backend.nodes.network.soc_client import (
    send_detection_to_soc
)

from backend.nodes.network.validation import (
    validate_network_event
)


app = Flask(__name__)


SAFE_PORTS = {
    53,
    80,
    443,
    5228
}


def is_micro_flow_fastpath(
    event,
    features,
    triggered_rules
):
    """
    Safe micro-flow bypass.

    Only applies when:
    - no rule fired
    - <= 10 packets
    - <= 2 SYN
    - <= 1 RST
    - destination port is trusted common service
    """

    destination_port = int(
        event["destination_port"]
    )

    packet_count = int(
        features["Packet count"]
    )

    syn_count = int(
        features["SYN flag count"]
    )

    rst_count = int(
        features["RST flag count"]
    )

    return (
        len(triggered_rules) == 0
        and packet_count <= 10
        and syn_count <= 2
        and rst_count <= 1
        and destination_port in SAFE_PORTS
    )


def calculate_dynamic_rule_risk(
    features,
    triggered_rules
):
    """
    Calculate dynamic severity when
    behavioral rules fire.
    """

    if not triggered_rules:
        return None

    base_weights = {
        "N3_SYN_FLOOD": 82.0,
        "N3_RST_BURST": 86.0,
        "N3_PORT_SCAN_SUSPECTED": 89.0,
        "N3_UDP_VOLUMETRIC_FLOOD": 92.0,
        "N3_ICMP_SMURF_FLOOD": 92.0
    }

    base_weight = max(
        base_weights.get(
            rule,
            80.0
        )
        for rule in triggered_rules
    )

    flow_rate = float(
        features["Flow Packets/s"]
    )

    bytes_transferred = float(
        features["Bytes transferred"]
    )

    destinations = int(
        features["Number of destinations"]
    )

    volumetric_boost = (
        min(
            flow_rate / 100.0,
            6.0
        )
        +
        min(
            bytes_transferred / 25000.0,
            4.0
        )
    )

    destination_boost = min(
        destinations * 0.2,
        7.0
    )

    final_score = (
        base_weight
        + volumetric_boost
        + destination_boost
    )

    return round(
        float(
            np.clip(
                final_score,
                75.0,
                99.99
            )
        ),
        4
    )


@app.route(
    "/health",
    methods=["GET"]
)
def health():

    return jsonify({
        "status": "running",
        "service": "network_node",
        "port": 5004
    }), 200


@app.route(
    "/api/network-event",
    methods=["POST"]
)
def receive_network_event():

    event = request.get_json(
        silent=True
    )

    if not event:
        return jsonify({
            "error": "No network event received"
        }), 400

    try:

        # Reject malformed events before feature building changes destination
        # history. Valid events retain the existing conversion and ML path.
        validate_network_event(event)
        context = accept_node_context(event, request.headers)
        event_id = new_event_id(event)

        # -------------------------------------------------
        # 1. BUILD EXACT 16 FEATURES
        # -------------------------------------------------

        features = build_network_features(
            event
        )

        # -------------------------------------------------
        # 2. RUN RULE ENGINE FIRST
        # -------------------------------------------------

        triggered_rules = (
            evaluate_network_rules(
                features
            )
        )

        # -------------------------------------------------
        # 3. MICRO-FLOW FASTPATH
        # -------------------------------------------------

        if is_micro_flow_fastpath(
            event,
            features,
            triggered_rules
        ):

            ml_result = {
                "prediction": 0,
                "ml_confidence": 0.00001,
                "risk_score": 0.001
            }

            attack_type = (
                "normal_network_traffic"
            )

        else:

            # ---------------------------------------------
            # 4. RUN ML MODEL
            # ---------------------------------------------

            ml_result = (
                predict_network_features(
                    features
                )
            )

            # ---------------------------------------------
            # 5. DYNAMIC RULE RISK
            # ---------------------------------------------

            dynamic_rule_risk = (
                calculate_dynamic_rule_risk(
                    features,
                    triggered_rules
                )
            )

            if dynamic_rule_risk is not None:

                final_risk_score = max(
                    ml_result["risk_score"],
                    dynamic_rule_risk
                )

                ml_result[
                    "risk_score"
                ] = round(
                    final_risk_score,
                    4
                )

                ml_result[
                    "prediction"
                ] = 1

            if triggered_rules:

                attack_type = (
                    triggered_rules[0]
                    .lower()
                )

            elif (
                ml_result[
                    "prediction"
                ] == 1
            ):

                attack_type = (
                    "network_intrusion"
                )

            else:

                attack_type = (
                    "normal_network_traffic"
                )

        # -------------------------------------------------
        # 6. BUILD SOC DETECTION
        # -------------------------------------------------

        detection = {
            "event_id": event_id,
            "node": "network_node",

            "source_ip": str(
                event["source_ip"]
            ),

            "prediction": (
                ml_result[
                    "prediction"
                ]
            ),

            "attack_type": (
                attack_type
            ),

            "ml_confidence": (
                ml_result[
                    "ml_confidence"
                ]
            ),

            "risk_score": (
                ml_result[
                    "risk_score"
                ]
            ),

            "triggered_rules": (
                triggered_rules
            ),

            "timestamp": (
                event["timestamp"]
            )
        }

        # -------------------------------------------------
        # 7. SEND TO CENTRAL SOC
        # -------------------------------------------------

        sign_detection(detection, context)
        soc_result = (
            send_detection_to_soc(
                detection
            )
        )

        return jsonify({
            "features": features,
            "detection": detection,
            "soc": soc_result
        }), 200 if soc_result["sent"] else 502

    except ValueError as error:

        return jsonify({
            "error": str(error)
        }), 400

    except Exception as error:

        return jsonify({
            "error": str(error)
        }), 500


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5004,
        debug=True
    )
