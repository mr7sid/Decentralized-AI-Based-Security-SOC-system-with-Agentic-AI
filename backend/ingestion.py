"""Canonical event identity and atomic ingestion. No model/scoring policy here."""

from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from ipaddress import ip_address
import math

from flask import current_app, jsonify
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from database.db import db
from database.models import Detection
from backend.correlation.engine import correlate_detection
from backend.incidents.manager import create_or_update_incident
from backend.nodes.event_identity import parse_event_id


def _validate_text(value):
    if "\x00" in value:
        raise ValueError("Security-event text must not contain NUL characters.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise ValueError("Security-event text must be valid Unicode.") from error


def canonicalize(payload):
    if not isinstance(payload, dict):
        raise ValueError("Request body must be a JSON object.")
    required = ("node", "source_ip", "prediction", "attack_type", "ml_confidence",
                "risk_score", "triggered_rules", "timestamp")
    missing = [name for name in required if name not in payload]
    if missing:
        raise ValueError(f"Missing required fields: {missing}")
    for name, limit in (("node", 50), ("source_ip", 45), ("attack_type", 100)):
        if not isinstance(payload[name], str) or not payload[name].strip() or len(payload[name]) > limit:
            raise ValueError(f"{name} must be a non-empty string of at most {limit} characters.")
        _validate_text(payload[name])
    canonical_ip = str(ip_address(payload["source_ip"]))
    prediction = payload["prediction"]
    if isinstance(prediction, bool) or prediction not in (0, 1):
        raise ValueError("prediction must be 0 or 1.")
    numbers = {}
    for name, maximum in (("ml_confidence", 1), ("risk_score", 100)):
        if isinstance(payload[name], bool):
            raise ValueError(f"{name} must be a finite number.")
        try:
            number = float(payload[name])
        except (ValueError, TypeError, OverflowError) as error:
            raise ValueError(f"{name} must be a finite number.") from error
        if not math.isfinite(number) or not 0 <= number <= maximum:
            raise ValueError(f"{name} must be between 0 and {maximum}.")
        numbers[name] = number
    rules = payload["triggered_rules"]
    if not isinstance(rules, list) or any(not isinstance(rule, str) for rule in rules):
        raise ValueError("triggered_rules must be a list of strings.")
    for rule in rules:
        _validate_text(rule)
    if not isinstance(payload["timestamp"], str):
        raise ValueError("timestamp must be an ISO-8601 string.")
    timestamp = datetime.fromisoformat(payload["timestamp"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)
    timestamp = timestamp.astimezone(timezone.utc)
    canonical = dict(node=payload["node"], source_ip=canonical_ip, prediction=int(prediction),
                     attack_type=payload["attack_type"], **numbers,
                     triggered_rules=sorted(set(rules)), timestamp=timestamp.isoformat())
    for name in ("action", "risk_level"):
        if name in payload:
            if not isinstance(payload[name], str):
                raise ValueError(f"{name} must be a string when supplied.")
            _validate_text(payload[name])
            canonical[name] = payload[name]
    if 'behavior' in payload:
        value = payload['behavior']
        if (not isinstance(value, dict) or set(value) != {'login_failed'}
                or type(value['login_failed']) is not bool or payload['node'] != 'authentication_node'):
            raise ValueError('Invalid authentication behavior metadata.')
        canonical['behavior'] = value
    if 'asset_context' in payload:
        canonical['asset_context'] = payload['asset_context']
    return parse_event_id(payload.get("event_id")), canonical, timestamp


def _lock_source(source_ip):
    dialect = db.engine.dialect.name
    if dialect == "postgresql":
        # Transaction-scoped and shared by all workers. Serialize incidents for
        # the same source, including distinct simultaneous genuine events.
        key = int.from_bytes(hashlib.sha256(source_ip.encode()).digest()[:8], "big", signed=True)
        db.session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": key})
    elif dialect == "sqlite":
        # SQLite is used only by isolated tests; take its writer lock up front.
        db.session.execute(text("BEGIN IMMEDIATE"))
    else:
        raise RuntimeError("Atomic ingestion supports PostgreSQL and SQLite only.")


def _existing(node, event_id):
    if event_id is None:
        return None
    return Detection.query.filter_by(node=node, event_id=event_id).first()


def _replay(existing, canonical):
    if existing.canonical_payload != canonical:
        db.session.rollback()
        return jsonify({"error": "event_id was already used with conflicting event data."}), 409
    if existing.ingestion_result is None:
        raise RuntimeError("Stored event is missing its completed ingestion result.")
    body = deepcopy(existing.ingestion_result)
    body["duplicate"] = True
    response = jsonify(body)
    # Read-only replay: release transaction locks without modifying anything.
    db.session.rollback()
    return response, 200


def ingest_detection(payload):
    try:
        event_id, canonical, timestamp = canonicalize(payload)
        from backend.agent.ingestion_identity import verify_detection
        settings = current_app.config.get('AGENT_SETTINGS', {})
        context = verify_detection(payload, settings.get('assets', {}))
        if context is not None:
            from backend.agent.storage import guard_url
            guard_url(db.engine.url)
            if not event_id: raise ValueError('Attributed detections require an event UUID.')
    except (ValueError, OverflowError) as error:
        return jsonify({"error": str(error)}), 400

    try:
        _lock_source(canonical["source_ip"])
        existing = _existing(canonical["node"], event_id)
        if existing is not None:
            return _replay(existing, canonical)

        detection = Detection(
            node=payload["node"], source_ip=payload["source_ip"],
            prediction=canonical["prediction"], attack_type=payload["attack_type"],
            ml_confidence=canonical["ml_confidence"], risk_score=canonical["risk_score"],
            triggered_rules=payload["triggered_rules"], timestamp=timestamp,
            event_id=event_id, canonical_payload=canonical if event_id else None,
        )
        db.session.add(detection)
        db.session.flush()  # IDs and evidence visible within this transaction.
        if context is not None:
            from backend.agent.ingestion_identity import attribute
            attribute(db.session.connection(), detection.id, context, canonical['node'], settings)
        correlation = correlate_detection(detection)
        incident = create_or_update_incident(detection, correlation)
        body = dict(message="Detection stored successfully", detection=detection.to_dict(),
                    correlation=correlation, incident=incident.to_dict() if incident else None,
                    duplicate=False)
        if event_id is not None:
            detection.ingestion_result = deepcopy(body)
        response = jsonify(body)  # Serialization failure must also roll back.
        db.session.commit()       # The single commit for all four operations.
        return response, 201
    except IntegrityError:
        # Different source IPs can race on the same (node, event_id). The DB
        # uniqueness constraint waits for the winner; roll back the loser,
        # then classify its key reuse without applying incident updates.
        db.session.rollback()
        try:
            existing = _existing(canonical["node"], event_id)
            if existing is not None:
                return _replay(existing, canonical)
        except Exception:
            db.session.rollback()
        db.session.rollback()  # Also close an unsuccessful winner-lookup transaction.
        current_app.logger.exception("Detection uniqueness/transaction failure")
        return jsonify({"error": "Detection processing failed."}), 500
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Atomic detection processing failed")
        return jsonify({"error": "Detection processing failed."}), 500
