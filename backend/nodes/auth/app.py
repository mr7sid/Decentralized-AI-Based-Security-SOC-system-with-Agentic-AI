from datetime import datetime
from ipaddress import ip_address

from flask import (
    Flask,
    jsonify,
    request
)

from .feature_builder import build_features
from .model import predict_auth_event
from .rules import evaluate_auth_rules
from .soc_client import send_detection
from .state_tracker import AuthStateTracker
from backend.nodes.event_identity import new_event_id, parse_event_id
from backend.agent.ingestion_identity import accept_node_context, sign_detection


app = Flask(__name__)

state_tracker = AuthStateTracker()


REQUIRED_FIELDS = [
    "username",
    "source_ip",
    "login_successful",
    "timestamp",
    "user_agent",
]


def validate_event(event):
    """
    Validate one incoming authentication event.
    """

    if not isinstance(
        event,
        dict
    ):
        return (
            "Request body must be "
            "a JSON object."
        )

    missing = [
        field
        for field in REQUIRED_FIELDS
        if field not in event
    ]

    if missing:
        return {
            "error":
                "Missing required fields.",

            "missing_fields":
                missing
        }

    text_fields = (
        "username",
        "source_ip",
        "timestamp",
        "user_agent",
    )

    if not all(
        isinstance(
            event[field],
            str
        )
        and event[field].strip()
        for field in text_fields
    ):
        return (
            "username, source_ip, timestamp, "
            "and user_agent must be "
            "non-empty strings."
        )

    if not isinstance(
        event["login_successful"],
        bool
    ):
        return (
            "login_successful must "
            "be a boolean."
        )

    try:
        ip_address(event["source_ip"])
    except ValueError:
        return "source_ip must be a valid IPv4 or IPv6 address."

    try:
        datetime.fromisoformat(
            event["timestamp"].replace(
                "Z",
                "+00:00"
            )
        )

    except ValueError:
        return (
            "timestamp must be a valid "
            "ISO-8601 timestamp."
        )

    try:
        parse_event_id(event.get("event_id"))
    except ValueError as error:
        return str(error)

    return None


@app.route(
    "/health",
    methods=["GET"]
)
def health():
    """
    Authentication Node health check.
    """

    return jsonify({
        "status": "running",
        "service": "authentication_node",
        "port": 5002
    }), 200


@app.route(
    "/api/auth-event",
    methods=["POST"]
)
def receive_auth_event():
    """
    Receive one login event and run the
    complete Authentication detection pipeline.
    """

    event = request.get_json(
        silent=True
    )

    validation_error = validate_event(
        event
    )

    if validation_error:

        if isinstance(
            validation_error,
            dict
        ):
            return jsonify(
                validation_error
            ), 400

        return jsonify({
            "error":
                validation_error
        }), 400

    try:
        context = accept_node_context(event, request.headers)
        event_id = new_event_id(event)
        # Features include this attempt, but counters are retained only after
        # all local analysis and detection assembly succeed.
        with state_tracker.pending_event(
            event["source_ip"],
            event["username"],
            event["login_successful"]
        ) as state:
            features = build_features(event, state)
            ml_result = predict_auth_event(features)
            triggered_rules = evaluate_auth_rules(
                features,
                ml_result["risk_score"]
            )
            detection = {
                "event_id": event_id,
                "node": "authentication_node",
                "source_ip": event["source_ip"],
                "prediction": ml_result["prediction"],
                "attack_type": "account_takeover",
                "ml_confidence": ml_result["ml_confidence"],
                "risk_score": ml_result["risk_score"],
                "risk_level": ml_result["risk_level"],
                "action": ml_result["action"],
                "triggered_rules": triggered_rules,
                "timestamp": event["timestamp"],
                "behavior": {"login_failed": not event['login_successful']},
            }
            sign_detection(detection, context)

    except ValueError as error:

        return jsonify({
            "error":
                str(error)
        }), 422

    except Exception as error:

        return jsonify({
            "error":
                f"Authentication processing "
                f"failed: {error}"
        }), 500

    # -----------------------------------------------------
    # SEND RESULT TO CENTRAL SOC
    # -----------------------------------------------------

    # A forwarding failure does not undo successful local analysis. Without
    # an event ID, a later request is counted as a separate attempt.
    soc_result = send_detection(
        detection
    )

    status_code = (
        200
        if soc_result["sent"]
        else 502
    )

    # -----------------------------------------------------
    # RETURN DEBUG / TEST RESPONSE
    # -----------------------------------------------------

    return jsonify({
        "features":
            features,

        "detection":
            detection,

        "soc":
            soc_result
    }), status_code


if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5002,
        debug=True
    )
