"""Explicit, transactional PostgreSQL migration; never reads .env.

Set SOC_MIGRATION_DATABASE_URL to the approved target, then run:
    python -m database.migrate_event_identity
This migration adds nullable columns only; no existing row is updated/deleted.
"""

import os

from sqlalchemy import create_engine, inspect, text


CONSTRAINT = "uq_detections_node_event_id"


def upgrade(connection):
    if connection.dialect.name != "postgresql":
        raise RuntimeError("This migration requires PostgreSQL.")
    columns = {column["name"] for column in inspect(connection).get_columns("detections")}
    additions = {"event_id": "UUID", "canonical_payload": "JSON", "ingestion_result": "JSON"}
    for name, sql_type in additions.items():
        if name not in columns:
            connection.execute(text(f"ALTER TABLE detections ADD COLUMN {name} {sql_type} NULL"))
    # Check types on rerun; never silently accept incompatible existing columns.
    inspected = inspect(connection).get_columns("detections")
    actual = {column["name"]: str(column["type"]).upper() for column in inspected}
    nullable = {column["name"]: column["nullable"] for column in inspected}
    for name, sql_type in additions.items():
        if actual[name] != sql_type or not nullable[name]:
            raise RuntimeError(f"Unexpected type for detections.{name}; migration rolled back.")
    constraints = inspect(connection).get_unique_constraints("detections")
    named = next((item for item in constraints if item["name"] == CONSTRAINT), None)
    if named is None:
        connection.execute(text(
            f"ALTER TABLE detections ADD CONSTRAINT {CONSTRAINT} UNIQUE (node, event_id)"
        ))
    elif (named["column_names"] != ["node", "event_id"]
          or named.get("dialect_options", {}).get("postgresql_nulls_not_distinct", False)):
        raise RuntimeError("Unexpected event identity constraint; migration rolled back.")


def main():
    url = os.environ.get("SOC_MIGRATION_DATABASE_URL")
    if not url:
        raise SystemExit("Set SOC_MIGRATION_DATABASE_URL explicitly. No .env is loaded.")
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            upgrade(connection)
        print("Event identity migration committed. Existing records were not updated or deleted.")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
