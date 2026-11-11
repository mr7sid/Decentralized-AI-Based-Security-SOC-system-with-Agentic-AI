
import os

from dotenv import load_dotenv
from flask import Flask, request, jsonify
from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.exc import SQLAlchemyError

from database.db import db
from backend.ingestion import ingest_detection
from backend.readiness import readiness_check
from backend.dashboard import register_dashboard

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

app.config["SQLALCHEMY_DATABASE_URI"] = URL.create(
    "postgresql", username=DB_USER, password=DB_PASSWORD,
    host=DB_HOST, port=int(DB_PORT) if DB_PORT else None, database=DB_NAME,
)

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
    "isolation_level": "READ COMMITTED", "pool_pre_ping": True,
    "connect_args": {"connect_timeout": 5},
}


# Connect SQLAlchemy with our Flask application.
db.init_app(app)
app.add_url_rule("/ready", view_func=readiness_check, methods=["GET"])
register_dashboard(app)
from backend.agent import register_agent
register_agent(app)


# ---------------------------------------------------------
# EXPLICIT DATABASE MIGRATION
# ---------------------------------------------------------

# Schema changes are applied explicitly via database.migrate_event_identity.


# ---------------------------------------------------------
# HEALTH CHECK
# ---------------------------------------------------------

@app.route("/health", methods=["GET"])
def health_check():
    # An independent read-only connection avoids touching ingestion sessions.
    # This verifies connectivity, not that the schema migration was applied.
    try:
        with db.engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError:
        return jsonify({
            "status": "degraded", "service": "central_soc_backend",
            "database": "unavailable"
        }), 503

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
    return ingest_detection(request.get_json(silent=True))


# ---------------------------------------------------------
# START SERVER
# ---------------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
