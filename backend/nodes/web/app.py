from datetime import datetime, timezone

from flask import Flask, jsonify, request

from backend.nodes.web.feature_builder import (
    build_web_features
)

from backend.nodes.web.model import (
    predict_web_features
)

from backend.nodes.web.rules import (
    evaluate_web_rules
)

from backend.nodes.web.soc_client import (
    send_detection_to_soc
)


app = Flask(__name__)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "running",
        "service": "web_node",
        "port": 5003
    }), 200


@app.route(
    "/api/web-event",
    methods=["POST"]
)
def receive_web_event():

    event = request.get_json(
        silent=True
    )

    if not event:
        return jsonify({
            "error": "No web event received"
        }), 400

    required_fields = [
        "source_ip",
        "method",
        "path",
        "status_code",
        "bytes",
        "timestamp"
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in event
    ]

    if missing_fields:
        return jsonify({
            "error": "Missing required fields",
            "missing_fields": missing_fields
        }), 400

    try:

        features = build_web_features(
            event
        )

        ml_result = predict_web_features(
            features
        )

        triggered_rules = evaluate_web_rules(
            features,
            ml_result["risk_score"]
        )

        if features["has_sqli"] == 1:

            attack_type = (
                "sqli_or_xss_attempt"
            )

        elif (
            features[
                "has_path_traversal"
            ] == 1
        ):

            attack_type = (
                "path_traversal_attempt"
            )

        elif (
            ml_result[
                "risk_score"
            ] >= 70
        ):

            attack_type = (
                "high_severity_web_attack"
            )

        elif (
            ml_result[
                "risk_score"
            ] >= 55
        ):

            attack_type = (
                "medium_severity_web_attack"
            )

        elif (
            ml_result[
                "prediction"
            ] == 1
        ):

            attack_type = (
                "suspicious_web_traffic"
            )

        else:

            attack_type = (
                "benign_web_traffic"
            )

        detection = {
            "node": "web_node",

            "source_ip": (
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
                event.get(
                    "timestamp"
                )
                or datetime.now(
                    timezone.utc
                ).isoformat()
            )
        }

        soc_result = send_detection_to_soc(
            detection
        )

        return jsonify({
            "features": features,
            "detection": detection,
            "soc": soc_result
        }), 200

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
        port=5003,
        debug=True
    )