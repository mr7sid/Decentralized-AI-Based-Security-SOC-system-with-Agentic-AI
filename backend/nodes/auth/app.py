from datetime import datetime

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

    # -----------------------------------------------------
    # 1. UPDATE AUTH STATE
    # -----------------------------------------------------

    state = state_tracker.record_event(
        event["source_ip"],
        event["username"],
        event["login_successful"]
    )

    try:

        # -------------------------------------------------
        # 2. BUILD EXACT 9 MODEL FEATURES
        # -------------------------------------------------

        features = build_features(
            event,
            state
        )

        # -------------------------------------------------
        # 3. RUN UPDATED CONTINUOUS AUTH MODEL
        # -------------------------------------------------

        ml_result = predict_auth_event(
            features
        )

        # -------------------------------------------------
        # 4. RUN AUTH BEHAVIORAL RULES
        # -------------------------------------------------

        triggered_rules = evaluate_auth_rules(
            features,
            ml_result["risk_score"]
        )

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
    # 5. BUILD COMMON SOC DETECTION FORMAT
    # -----------------------------------------------------

    detection = {
        "node":
            "authentication_node",

        "source_ip":
            event["source_ip"],

        "prediction":
            ml_result["prediction"],

        "attack_type":
            "account_takeover",

        "ml_confidence":
            ml_result["ml_confidence"],

        "risk_score":
            ml_result["risk_score"],

        "risk_level":
            ml_result["risk_level"],

        "action":
            ml_result["action"],

        "triggered_rules":
            triggered_rules,

        "timestamp":
            event["timestamp"],
    }

    # -----------------------------------------------------
    # 6. SEND RESULT TO CENTRAL SOC
    # -----------------------------------------------------

    soc_result = send_detection(
        detection
    )

    status_code = (
        200
        if soc_result["sent"]
        else 502
    )

    # -----------------------------------------------------
    # 7. RETURN DEBUG / TEST RESPONSE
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