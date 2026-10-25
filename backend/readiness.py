"""Read-only schema contract checks; no DDL or record changes."""

from flask import jsonify
from sqlalchemy import inspect, text
from sqlalchemy.exc import SQLAlchemyError

from database.db import db
from database.models import Detection, Incident


def _type_name(column_type, dialect):
    name = " ".join(str(column_type.compile(dialect=dialect)).upper().split())
    if dialect.name == "postgresql" and name == "FLOAT":
        return "DOUBLE PRECISION"
    return name


def schema_issues(connection):
    inspector = inspect(connection)
    problems = []
    for model in (Detection, Incident):
        name = model.__tablename__
        if not inspector.has_table(name):
            problems.append(dict(table=name, issue="missing_table"))
            continue
        actual = {column["name"]: column for column in inspector.get_columns(name)}
        for expected in model.__table__.columns:
            if expected.name not in actual:
                problems.append(dict(table=name, column=expected.name, issue="missing_column"))
                continue
            column = actual[expected.name]
            if _type_name(column["type"], connection.dialect) != _type_name(expected.type, connection.dialect):
                problems.append(dict(table=name, column=expected.name, issue="incompatible_type"))
            if column["nullable"] != expected.nullable:
                problems.append(dict(table=name, column=expected.name, issue="incompatible_nullability"))
        if inspector.get_pk_constraint(name).get("constrained_columns") != ["id"]:
            problems.append(dict(table=name, issue="incompatible_primary_key"))
        if connection.dialect.name == "postgresql" and "id" in actual:
            if not actual["id"].get("default") and not actual["id"].get("identity"):
                problems.append(dict(table=name, column="id", issue="missing_id_generator"))
    if inspector.has_table("detections"):
        key = next((item for item in inspector.get_unique_constraints("detections")
                    if item["name"] == "uq_detections_node_event_id"), None)
        if (key is None or key["column_names"] != ["node", "event_id"]
                or key.get("dialect_options", {}).get("postgresql_nulls_not_distinct", False)):
            problems.append(dict(table="detections", issue="missing_or_incompatible_event_key"))
    return problems


def readiness_check():
    try:
        with db.engine.connect() as connection:
            if connection.dialect.name == "postgresql":
                connection = connection.execution_options(postgresql_readonly=True)
            connection.execute(text("SELECT 1"))
            problems = schema_issues(connection)
    except SQLAlchemyError:
        return jsonify(dict(service="central_soc_backend", status="not_ready",
                            database="unavailable", schema="unknown")), 503
    ready = not problems
    return jsonify(dict(service="central_soc_backend", status="ready" if ready else "not_ready",
                        database="connected", schema="ready" if ready else "not_ready",
                        issues=problems)), 200 if ready else 503
