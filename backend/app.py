
import os
from datetime import datetime

from dotenv import load_dotenv
from flask import Flask, request, jsonify

from database.db import db
from database.models import Detection, Incident

from backend.correlation.engine import (
    correlate_detection
)

from backend.incidents.manager import (
    create_or_update_incident
)


# ---------------------------------------------------------
# LOAD ENVIRONMENT VARIABLES
# ---------------------------------------------------------

load_dotenv()


# ---------------------------------------------------------
# CREATE FLASK APPLICATION
# ---------------------------------------------------------

app = Flask(__name__)


# ---------------------------------------------------------
# DATABASE CONFIGURATION
# ---------------------------------------------------------

DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_HOST = os.getenv("DB_HOST")
DB_PORT = os.getenv("DB_PORT")
DB_NAME = os.getenv("DB_NAME")

app.config["SQLALCHEMY_DATABASE_URI"] = (
    f"postgresql://{DB_USER}:{DB_PASSWORD}"
    f"@{DB_HOST}:{DB_PORT}/{DB_NAME}"
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False


# Connect SQLAlchemy with our Flask application.
db.init_app(app)


# ---------------------------------------------------------
# CREATE DATABASE TABLES
# ---------------------------------------------------------

with app.app_context():
    db.create_all()


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

@app.route("/health", methods=["GET"])
def health_check():

    return jsonify({
        "status": "running",
        "service": "central_soc_backend",
        "database": "connected"
    }), 200


# ---------------------------------------------------------
# RECEIVE AND STORE DETECTIONS
# ---------------------------------------------------------

@app.route("/api/detections", methods=["POST"])
def receive_detection():

    detection = request.get_json(
        silent=True
    )

    if not detection:
        return jsonify({
            "error": "No detection data received"
        }), 400

    required_fields = [
        "node",
        "source_ip",
        "prediction",
        "attack_type",
        "ml_confidence",
        "triggered_rules",
        "risk_score",
        "timestamp"
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in detection
    ]

    if missing_fields:
        return jsonify({
            "error": "Missing required fields",
            "missing_fields": missing_fields
        }), 400

    try:

        # -------------------------------------------------
        # 1. CONVERT TIMESTAMP
        # -------------------------------------------------

        timestamp = datetime.fromisoformat(
            detection["timestamp"].replace(
                "Z",
                "+00:00"
            )
        )

        # -------------------------------------------------
        # 2. CREATE DATABASE DETECTION
        # -------------------------------------------------

        new_detection = Detection(
            node=detection["node"],
            source_ip=detection["source_ip"],
            prediction=detection["prediction"],
            attack_type=detection["attack_type"],
            ml_confidence=detection["ml_confidence"],
            risk_score=detection["risk_score"],
            triggered_rules=detection["triggered_rules"],
            timestamp=timestamp
        )

        # -------------------------------------------------
        # 3. SAVE DETECTION
        # -------------------------------------------------

        db.session.add(
            new_detection
        )

        db.session.commit()

        # -------------------------------------------------
        # 4. RUN CORRELATION ENGINE
        # -------------------------------------------------

        correlation_result = correlate_detection(
            new_detection
        )

        # -------------------------------------------------
        # 5. CREATE OR UPDATE INCIDENT
        # -------------------------------------------------

        incident = create_or_update_incident(
            new_detection,
            correlation_result
        )

        # -------------------------------------------------
        # 6. DETECTION DEBUG OUTPUT
        # -------------------------------------------------

        print(
            "\nDetection stored in PostgreSQL"
        )

        print(
            "--------------------------------"
        )

        print(
            f"ID: {new_detection.id}"
        )

        print(
            f"Node: {new_detection.node}"
        )

        print(
            f"Source IP: "
            f"{new_detection.source_ip}"
        )

        print(
            f"Risk Score: "
            f"{new_detection.risk_score}"
        )

        print(
            f"Triggered Rules: "
            f"{new_detection.triggered_rules}"
        )

        # -------------------------------------------------
        # 7. CORRELATION DEBUG OUTPUT
        # -------------------------------------------------

        print(
            "\nCorrelation Result"
        )

        print(
            "--------------------------------"
        )

        print(
            f"Correlation Risk: "
            f"{correlation_result['correlation_risk_score']}"
        )

        print(
            f"Severity: "
            f"{correlation_result['severity']}"
        )

        print(
            f"Nodes: "
            f"{correlation_result['nodes_involved']}"
        )

        print(
            f"Events: "
            f"{correlation_result['event_count']}"
        )

        print(
            f"Multi-stage: "
            f"{correlation_result['multi_stage_attack']}"
        )

        print(
            f"Reasons: "
            f"{correlation_result['reasons']}"
        )

        # -------------------------------------------------
        # 8. INCIDENT DEBUG OUTPUT
        # -------------------------------------------------

        if incident:

            print(
                "\nIncident Result"
            )

            print(
                "--------------------------------"
            )

            print(
                f"Incident ID: {incident.id}"
            )

            print(
                f"Alert Name: {incident.alert_name}"
            )

            print(
                f"Source IP: {incident.source_ip}"
            )

            print(
                f"Severity: {incident.severity}"
            )

            print(
                f"Status: {incident.status}"
            )

            print(
                f"Verdict: {incident.verdict}"
            )

            print(
                f"Correlation Risk: "
                f"{incident.correlation_risk_score}"
            )

        else:

            print(
                "\nIncident Result"
            )

            print(
                "--------------------------------"
            )

            print(
                "No incident created. "
                "Correlation threshold not reached."
            )

        # -------------------------------------------------
        # 9. RETURN DETECTION + CORRELATION + INCIDENT
        # -------------------------------------------------

        return jsonify({
            "message":
                "Detection stored successfully",

            "detection":
                new_detection.to_dict(),

            "correlation":
                correlation_result,

            "incident":
                (
                    incident.to_dict()
                    if incident
                    else None
                )
        }), 201

    except Exception as error:

        db.session.rollback()

        print(
            "\nCentral SOC processing failed"
        )

        print(
            "--------------------------------"
        )

        print(
            str(error)
        )

        return jsonify({
            "error": str(error)
        }), 500


# ---------------------------------------------------------
# START SERVER
# ---------------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
