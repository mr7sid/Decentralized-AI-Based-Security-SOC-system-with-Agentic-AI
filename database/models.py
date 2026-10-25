from database.db import db


class Detection(db.Model):
    __tablename__ = "detections"
    __table_args__ = (db.UniqueConstraint("node", "event_id", name="uq_detections_node_event_id"),)

    # Legacy rows keep NULL IDs; PostgreSQL permits multiple NULLs in UNIQUE.
    event_id = db.Column(db.Uuid(as_uuid=False), nullable=True)
    canonical_payload = db.Column(db.JSON, nullable=True)
    ingestion_result = db.Column(db.JSON, nullable=True)

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    node = db.Column(
        db.String(50),
        nullable=False
    )

    source_ip = db.Column(
        db.String(45),
        nullable=False
    )

    prediction = db.Column(
        db.Integer,
        nullable=False
    )

    attack_type = db.Column(
        db.String(100),
        nullable=False
    )

    ml_confidence = db.Column(
        db.Float,
        nullable=False
    )

    risk_score = db.Column(
        db.Float,
        nullable=False
    )

    triggered_rules = db.Column(
        db.JSON,
        nullable=False,
        default=list
    )

    timestamp = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    def to_dict(self):
        return {
            "id": self.id,
            "event_id": self.event_id,
            "node": self.node,
            "source_ip": self.source_ip,
            "prediction": self.prediction,
            "attack_type": self.attack_type,
            "ml_confidence": self.ml_confidence,
            "risk_score": self.risk_score,
            "triggered_rules": self.triggered_rules,
            "timestamp": self.timestamp.isoformat()
        }


class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(
        db.Integer,
        primary_key=True
    )

    source_ip = db.Column(
        db.String(45),
        nullable=False,
        index=True
    )

    alert_name = db.Column(
        db.String(200),
        nullable=False
    )

    severity = db.Column(
        db.String(20),
        nullable=False
    )

    correlation_risk_score = db.Column(
        db.Float,
        nullable=False
    )

    status = db.Column(
        db.String(30),
        nullable=False,
        default="NEW"
    )

    verdict = db.Column(
        db.String(30),
        nullable=False,
        default="UNDETERMINED"
    )

    nodes_involved = db.Column(
        db.JSON,
        nullable=False,
        default=list
    )

    attack_types = db.Column(
        db.JSON,
        nullable=False,
        default=list
    )

    triggered_rules = db.Column(
        db.JSON,
        nullable=False,
        default=list
    )

    detection_ids = db.Column(
        db.JSON,
        nullable=False,
        default=list
    )

    multi_stage_attack = db.Column(
        db.Boolean,
        nullable=False,
        default=False
    )

    description = db.Column(
        db.Text,
        nullable=True
    )

    event_time = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    alert_time = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    last_updated = db.Column(
        db.DateTime(timezone=True),
        nullable=False
    )

    def to_dict(self):
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "alert_name": self.alert_name,
            "severity": self.severity,
            "correlation_risk_score":
                self.correlation_risk_score,
            "status": self.status,
            "verdict": self.verdict,
            "nodes_involved": self.nodes_involved,
            "attack_types": self.attack_types,
            "triggered_rules": self.triggered_rules,
            "detection_ids": self.detection_ids,
            "multi_stage_attack":
                self.multi_stage_attack,
            "description": self.description,
            "event_time":
                self.event_time.isoformat(),
            "alert_time":
                self.alert_time.isoformat(),
            "last_updated":
                self.last_updated.isoformat()
        }
