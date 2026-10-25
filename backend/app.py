
import os

from dotenv import load_dotenv
from flask import Flask, request, jsonify

from database.db import db
from backend.ingestion import ingest_detection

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
app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"isolation_level": "READ COMMITTED"}


# Connect SQLAlchemy with our Flask application.
db.init_app(app)


# ---------------------------------------------------------
# EXPLICIT DATABASE MIGRATION
# ---------------------------------------------------------

# Schema changes are applied explicitly via database.migrate_event_identity.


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
