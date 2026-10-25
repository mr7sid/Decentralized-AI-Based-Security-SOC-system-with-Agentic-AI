
from datetime import datetime, timedelta, timezone

from database.db import db
from database.models import Incident


INCIDENT_WINDOW_MINUTES = 10


def _as_utc(value):
    """
    Normalize timestamps to UTC.
    """
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)

    return value.astimezone(timezone.utc)


def _build_alert_name(correlation_result):
    """
    Generate a readable alert name.
    """

    nodes = set(
        correlation_result["nodes_involved"]
    )

    if correlation_result["multi_stage_attack"]:
        return "Potential Multi-Stage Intrusion"

    if len(nodes) >= 3:
        return "Cross-Layer Suspicious Activity"

    if (
        "authentication_node" in nodes
        and "web_node" in nodes
    ):
        return "Suspicious Authentication and Web Activity"

    if "authentication_node" in nodes:
        return "Suspicious Authentication Activity"

    if "web_node" in nodes:
        return "Suspicious Web Activity"

    if "network_node" in nodes:
        return "Suspicious Network Activity"

    return "Suspicious Security Activity"


def _build_description(correlation_result):
    """
    Explain why an incident was generated.
    """

    nodes = correlation_result["nodes_involved"]
    severity = correlation_result["severity"]
    risk = correlation_result["correlation_risk_score"]
    event_count = correlation_result["event_count"]

    return (
        f"Suspicious activity from source IP "
        f"{correlation_result['source_ip']} "
        f"was correlated across "
        f"{len(nodes)} security node(s). "
        f"The current correlation risk score "
        f"is {risk} with severity {severity}. "
        f"The active correlation window contains "
        f"{event_count} meaningful detection(s)."
    )


def create_or_update_incident(
    detection,
    correlation_result
):
    """
    Create or update one incident per source IP
    within a rolling 10-minute processing window.
    """

    if not correlation_result["correlated"]:
        return None

    now = datetime.now(timezone.utc)

    window_start = now - timedelta(
        minutes=INCIDENT_WINDOW_MINUTES
    )

    existing_incident = (
        Incident.query
        .filter(
            Incident.source_ip == detection.source_ip,
            Incident.status != "RESOLVED",
            Incident.last_updated >= window_start
        )
        .order_by(
            Incident.last_updated.desc()
        )
        .first()
    )

    alert_name = _build_alert_name(
        correlation_result
    )

    description = _build_description(
        correlation_result
    )

    new_ids = set(
        correlation_result.get("detection_ids", [])
    )

    new_ids.add(detection.id)

    new_rules = set(
        correlation_result.get("triggered_rules", [])
    )

    if existing_incident:

        existing_incident.alert_name = alert_name

        existing_incident.severity = (
            correlation_result["severity"]
        )

        existing_incident.correlation_risk_score = (
            correlation_result["correlation_risk_score"]
        )

        existing_incident.nodes_involved = sorted(
            set(existing_incident.nodes_involved or [])
            | set(correlation_result["nodes_involved"])
        )

        existing_incident.attack_types = sorted(
            set(existing_incident.attack_types or [])
            | set(correlation_result["attack_types"])
        )

        existing_incident.triggered_rules = sorted(
            set(existing_incident.triggered_rules or [])
            | new_rules
        )

        existing_incident.detection_ids = sorted(
            set(existing_incident.detection_ids or [])
            | new_ids
        )

        existing_incident.multi_stage_attack = (
            existing_incident.multi_stage_attack
            or correlation_result["multi_stage_attack"]
        )

        existing_incident.description = description

        existing_incident.event_time = min(
            _as_utc(existing_incident.event_time),
            _as_utc(detection.timestamp)
        )

        existing_incident.last_updated = now

        # The ingestion caller owns the transaction, including this update.
        db.session.flush()

        return existing_incident

    new_incident = Incident(
        source_ip=detection.source_ip,
        alert_name=alert_name,
        severity=correlation_result["severity"],
        correlation_risk_score=correlation_result[
            "correlation_risk_score"
        ],
        status="NEW",
        verdict="UNDETERMINED",
        nodes_involved=correlation_result[
            "nodes_involved"
        ],
        attack_types=correlation_result[
            "attack_types"
        ],
        triggered_rules=sorted(new_rules),
        detection_ids=sorted(new_ids),
        multi_stage_attack=correlation_result[
            "multi_stage_attack"
        ],
        description=description,
        event_time=_as_utc(detection.timestamp),
        alert_time=now,
        last_updated=now
    )

    db.session.add(new_incident)
    db.session.flush()

    return new_incident
