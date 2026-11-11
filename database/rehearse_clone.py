"""Phase 6C: retained backup and clone. Never migrates or writes source data.

Run explicitly after approval: python -B -m database.rehearse_clone
Credentials are passed through subprocess environments, never command arguments.
No backup, clone, or validation schema is deleted, even on failure.
"""

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
from uuid import uuid4
from zoneinfo import ZoneInfo

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, text
from sqlalchemy.orm import scoped_session, sessionmaker

from database.inspect_existing import configured_target, public_target, QUERIES


ROOT = Path(__file__).resolve().parents[1]
TABLES = ("detections", "incidents")
NEW_COLUMNS = ("event_id", "canonical_payload", "ingestion_result")


def connect(url, readonly=True):
    connection = psycopg2.connect(
        host=url.host, port=url.port, dbname=url.database, user=url.username, password=url.password,
        connect_timeout=5, application_name="soc_phase6c_readonly" if readonly else "soc_phase6c_clone",
        options=f"-cdefault_transaction_read_only={'on' if readonly else 'off'} -ctimezone=UTC -cstatement_timeout=120000 -clock_timeout=5000",
    )
    connection.set_session(readonly=readonly, isolation_level="REPEATABLE READ")
    return connection


def state(connection):
    """Fingerprints only: record contents never leave memory except in pg_dump."""
    result = dict(counts={}, data_sha256={}, sequences={})
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_database(), current_setting('transaction_read_only')")
        result["database"], result["read_only"] = cursor.fetchone()
        cursor.execute(QUERIES["tables"])
        inventory = sorted((row[0], row[1]) for row in cursor.fetchall())
        if inventory and not all(schema.startswith("phase6c_validation_") or (schema == "public" and table in TABLES)
                                 for schema, table in inventory):
            raise RuntimeError("Unexpected tables: explicit verification plan required.")
        for table in TABLES:
            cursor.execute(sql.SQL("SELECT count(*) FROM public.{}").format(sql.Identifier(table)))
            result["counts"][table] = cursor.fetchone()[0]
            query = sql.SQL("SELECT (to_jsonb(t) - %s - %s - %s)::text FROM public.{} t ORDER BY id").format(sql.Identifier(table))
            cursor.execute(query, NEW_COLUMNS if table == "detections" else ("", "", ""))
            digest = hashlib.sha256()
            for row in cursor:
                digest.update(row[0].encode("utf-8") + b"\n")
            result["data_sha256"][table] = digest.hexdigest()
            cursor.execute(sql.SQL("SELECT last_value, is_called FROM public.{}").format(sql.Identifier(table + "_id_seq")))
            value, called = cursor.fetchone()
            result["sequences"][table] = dict(last_value=value, is_called=called)
        # Types, nullability, defaults, constraints and indexes; no role names.
        for name in ("columns", "constraints", "indexes"):
            cursor.execute(QUERIES[name])
            result[name] = [list(row) for row in cursor.fetchall() if row[0] == "public"]
    return result


def assert_preserved(before, after, schema=True):
    for name in ("counts", "data_sha256", "sequences"):
        if before[name] != after[name]:
            raise RuntimeError(f"Preservation check failed: {name}.")
    if schema:
        for name in ("columns", "constraints", "indexes"):
            if before[name] != after[name]:
                raise RuntimeError(f"Schema preservation check failed: {name}.")


def clone_tests(url, validation_schema, baseline):
    """Test copied restored data in its own schema; leave public/its sequences intact."""
    assert url.database != "fyp_soc" and url.database.startswith("fyp_soc_phase6c_")
    from flask import Flask
    from unittest.mock import patch
    from database.db import db
    from database.models import Detection, Incident
    from backend.readiness import schema_issues
    import importlib.util
    spec = importlib.util.spec_from_file_location("phase6c_backend", ROOT / "backend/app.py")
    backend = importlib.util.module_from_spec(spec)
    with patch("dotenv.load_dotenv"), patch.object(db, "init_app"), patch.dict(os.environ, dict(
        DB_HOST="127.0.0.1", DB_PORT="1", DB_NAME="unused_clone_audit", DB_USER="audit", DB_PASSWORD="audit"
    )):
        spec.loader.exec_module(backend)
    app = Flask("phase6c_clone_validation")
    app.logger.disabled = True
    app.config["SQLALCHEMY_DATABASE_URI"] = url
    app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"connect_args": {
        "options": f"-csearch_path={validation_schema} -ctimezone=UTC"}, "isolation_level": "READ COMMITTED"}
    db.init_app(app)
    app.add_url_rule("/api/detections", view_func=backend.receive_detection, methods=["POST"])
    checks = []
    with app.app_context():
        engine = db.engine
        connection = engine.connect()
        outer = connection.begin()
        session = scoped_session(sessionmaker(bind=connection, join_transaction_mode="create_savepoint", expire_on_commit=False))
        try:
            with patch.object(db, "session", session):
                client = app.test_client()
                def count():
                    return Detection.query.count(), Incident.query.count()
                def send(data, status=201):
                    response = client.post("/api/detections", json=data)
                    if response.status_code != status:
                        raise RuntimeError(f"Clone HTTP assertion failed: expected {status}, got {response.status_code}.")
                    return response.json
                if count() != (baseline["detections"], baseline["incidents"]):
                    raise RuntimeError("Copied legacy counts differ.")
                if Detection.query.first().to_dict()["event_id"] is not None:
                    raise RuntimeError("Expected legacy NULL identity.")
                checks.append("legacy ORM readability and baseline counts")
                ip = "2001:db8:" + ":".join(uuid4().hex[index:index + 4] for index in range(0, 24, 4))
                assert Detection.query.filter_by(source_ip=ip).count() == 0
                def payload(**changes):
                    return dict(dict(node="web_node", source_ip=ip, prediction=0, attack_type="phase6c_synthetic",
                                     ml_confidence=.1, risk_score=10, triggered_rules=["W"], event_id=str(uuid4()),
                                     timestamp="2026-01-01T12:00:00Z"), **changes)
                data = payload()
                first = send(data)
                assert first["correlation"]["correlation_risk_score"] == 18
                checks.append("first UUID ingestion")
                replay = send(data, 200)
                assert replay["detection"] == first["detection"] and replay["correlation"] == first["correlation"]
                assert count() == (baseline["detections"] + 1, baseline["incidents"])
                checks.append("UUID replay adds no evidence")
                send(dict(data, risk_score=20), 409)
                checks.append("conflicting reuse returns HTTP 409")
                send(payload())
                third = send(payload())
                assert third["correlation"]["correlation_risk_score"] == 33 and third["incident"] is not None
                checks.append("three genuine identical observations create expected incident")
                new = send(payload(risk_score=80, prediction=1))
                assert new["incident"]["id"] == third["incident"]["id"]
                checks.append("genuine observation updates same incident")
                legacy = payload()
                del legacy["event_id"]
                one, two = send(legacy), send(legacy)
                assert one["detection"]["id"] != two["detection"]["id"]
                checks.append("legacy requests remain non-idempotent")
                before = count()
                with patch("backend.ingestion.correlate_detection", side_effect=RuntimeError("controlled")):
                    send(payload(), 500)
                assert count() == before
                checks.append("correlation failure rolls back")
                from backend.incidents.manager import create_or_update_incident
                def fail_incident(*args):
                    create_or_update_incident(*args)
                    raise RuntimeError("controlled after incident update")
                incident_before = Incident.query.filter_by(id=third["incident"]["id"]).one().to_dict()
                with patch("backend.ingestion.create_or_update_incident", side_effect=fail_incident):
                    send(payload(), 500)
                assert count() == before
                assert Incident.query.filter_by(id=third["incident"]["id"]).one().to_dict() == incident_before
                checks.append("incident failure rolls back detection and update")
                with patch.object(session, "commit", side_effect=RuntimeError("controlled commit failure")):
                    send(payload(), 500)
                assert count() == before
                checks.append("commit failure rolls back")
                from backend.correlation.engine import _get_recent_detections
                other_ip = "2001:db8:" + ":".join(uuid4().hex[index:index + 4] for index in range(0, 24, 4))
                reference = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
                for seconds in [-3601, -3600, -601, -600, 1]:
                    send(payload(source_ip=other_ip, timestamp=(reference + timedelta(seconds=seconds)).isoformat()))
                current = send(payload(source_ip=other_ip))
                assert current["correlation"]["correlation_risk_score"] == 28
                assert len(_get_recent_detections(other_ip, reference, 10)) == 2
                assert len(_get_recent_detections(other_ip, reference, 60)) == 4
                checks.append("10/60 minute boundaries and future exclusion")
        finally:
            session.remove()
            outer.rollback()
            connection.close()
            engine.dispose()
    # Check schema readiness of the migrated public tables, not the test copies.
    engine = create_engine(url)
    try:
        with engine.connect().execution_options(postgresql_readonly=True) as connection:
            if schema_issues(connection):
                raise RuntimeError("Migrated clone schema is not ready.")
        checks.append("migrated public schema readiness")
    finally:
        engine.dispose()
    return checks


def main():
    source = configured_target()
    if (source.host, source.port, source.database) != ("127.0.0.1", 5432, "fyp_soc"):
        raise RuntimeError("Source target does not match approval.")
    run_id = datetime.now(ZoneInfo("Asia/Karachi")).strftime("%Y%m%d_%H%M%S") + "_" + uuid4().hex[:8]
    clone_name = "fyp_soc_phase6c_" + run_id
    clone = source.set(database=clone_name)
    assert clone.database != source.database and len(clone_name) <= 63
    directory = (Path.home() / "FypBackups" / ("phase6c_" + run_id)).resolve()
    assert directory != ROOT and ROOT not in directory.parents
    directory.mkdir(parents=True, exist_ok=False)
    backup = directory / "fyp_soc_before_event_identity.dump"
    report = dict(run_id=run_id, source=public_target(source), clone_database=clone_name,
                  backup=str(backup), commands=[], stages=[], original_database_migrated=False)
    def save():
        (directory / "verification.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    def stage(message):
        report["stages"].append(message)
        save()
        print(message, flush=True)
    environment = dict(os.environ, PGHOST=source.host, PGPORT=str(source.port), PGUSER=source.username or "",
                       PGPASSWORD=source.password or "", PGCONNECT_TIMEOUT="5", PGCLIENTENCODING="UTF8")
    environment.pop("PGSERVICE", None)
    environment.pop("PGSERVICEFILE", None)
    flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    def command(args, env):
        report["commands"].append(subprocess.list2cmdline([str(arg) for arg in args]))
        save()
        result = subprocess.run([str(arg) for arg in args], cwd=ROOT, env=env, creationflags=flags,
                                capture_output=True, text=True, timeout=180)
        if result.returncode:
            # Avoid emitting native logs which can contain credentials or row data.
            raise RuntimeError(f"{Path(args[0]).name} failed; exit {result.returncode}. Artifacts retained.")
        return result.stdout
    try:
        for tool in ("pg_dump", "pg_restore", "createdb"):
            if not shutil.which(tool):
                raise RuntimeError(f"Required tool unavailable: {tool}")
        with closing(connect(source)) as source_connection:
            with source_connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_setting('transaction_read_only'), current_setting('server_version')")
                database, readonly, version = cursor.fetchone()
                assert database == "fyp_soc" and readonly == "on"
                cursor.execute("SELECT rolsuper, rolcreatedb FROM pg_roles WHERE rolname=current_user")
                superuser, createdb = cursor.fetchone()
                cursor.execute("SELECT bool_and(pg_has_role(c.relowner,'USAGE') AND has_table_privilege(c.oid,'SELECT')) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname IN ('detections','incidents') AND c.relkind='r'")
                owners = cursor.fetchone()[0]
                if not owners or not (superuser or createdb):
                    raise RuntimeError("Required ownership/backup/clone-creation privileges missing.")
                report["privileges"] = dict(superuser=superuser, can_create_database=superuser or createdb,
                                             table_owner_roles_available=owners, server_version=version)
                before = state(source_connection)
                if before["counts"] != dict(detections=3723, incidents=3):
                    raise RuntimeError("Source counts changed; expected 3723 detections and 3 incidents.")
                report["source_before"] = before
                cursor.execute("SELECT pg_export_snapshot()")
                snapshot = cursor.fetchone()[0]
                readonly_env = dict(environment, PGOPTIONS="-cdefault_transaction_read_only=on")
                command([shutil.which("pg_dump"), "--host", source.host, "--port", str(source.port),
                         "--dbname", source.database, "--format=custom", "--snapshot", snapshot,
                         "--lock-wait-timeout=5s", "--no-password", "--file", str(backup)], readonly_env)
                report["backup_sha256"] = hashlib.sha256(backup.read_bytes()).hexdigest()
                report["backup_bytes"] = backup.stat().st_size
            source_connection.rollback()
        stage("Source snapshot backup created and SHA-256 recorded.")
        command([shutil.which("pg_restore"), "--list", str(backup)], environment)
        # CREATE DATABASE targets the maintenance database, never source data.
        write_env = dict(environment, PGOPTIONS="-cdefault_transaction_read_only=off")
        command([shutil.which("createdb"), "--host", source.host, "--port", str(source.port),
                 "--maintenance-db=postgres", "--template=template0", "--no-password", clone_name], write_env)
        report["clone_created"] = True
        stage("New disposable clone created; no existing database overwritten.")
        command([shutil.which("pg_restore"), "--host", source.host, "--port", str(source.port),
                 "--dbname", clone_name, "--no-owner", "--no-privileges", "--single-transaction",
                 "--exit-on-error", "--no-password", str(backup)], write_env)
        with closing(connect(clone)) as connection:
            restored = state(connection)
            assert_preserved(before, restored)
            connection.rollback()
        report["restored_before_migration"] = restored
        stage("Restore verified: counts, data fingerprints, columns, constraints, indexes and sequences match.")
        # The migration CLI receives only the guarded clone URL through env.
        migration_env = dict(write_env, SOC_MIGRATION_DATABASE_URL=clone.render_as_string(hide_password=False))
        report["migration_target"] = clone_name
        command([sys.executable, "-B", "-m", "database.migrate_event_identity"], migration_env)
        with closing(connect(clone)) as connection:
            migrated = state(connection)
            assert_preserved(before, migrated, schema=False)
            with connection.cursor() as cursor:
                cursor.execute("SELECT count(event_id), count(canonical_payload), count(ingestion_result) FROM public.detections")
                if cursor.fetchone() != (0, 0, 0):
                    raise RuntimeError("Legacy records unexpectedly gained identity data.")
            connection.rollback()
        report["migrated_clone"] = migrated
        stage("Clone-only migration verified; all original records and public sequences preserved.")
        schema = "phase6c_validation_" + uuid4().hex[:12]
        report["validation_schema"] = schema
        connection = connect(clone, readonly=False)
        try:
            with connection.cursor() as cursor:
                cursor.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
                for table in TABLES:
                    cursor.execute(sql.SQL("CREATE TABLE {}.{} (LIKE public.{} INCLUDING ALL)").format(
                        sql.Identifier(schema), sql.Identifier(table), sql.Identifier(table)))
                    sequence = table + "_id_seq"
                    cursor.execute(sql.SQL("CREATE SEQUENCE {}.{}").format(sql.Identifier(schema), sql.Identifier(sequence)))
                    cursor.execute(sql.SQL("ALTER TABLE {}.{} ALTER COLUMN id SET DEFAULT nextval(%s::regclass)").format(
                        sql.Identifier(schema), sql.Identifier(table)), (schema + "." + sequence,))
                    cursor.execute(sql.SQL("INSERT INTO {}.{} SELECT * FROM public.{}").format(
                        sql.Identifier(schema), sql.Identifier(table), sql.Identifier(table)))
                    seq = before["sequences"][table]
                    cursor.execute("SELECT setval(%s::regclass, %s, %s)", (schema + "." + sequence, seq["last_value"], seq["is_called"]))
            connection.commit()
        finally:
            connection.close()
        report["clone_tests_passed"] = clone_tests(clone, schema, before["counts"])
        with closing(connect(clone)) as connection:
            final_clone = state(connection)
            assert_preserved(migrated, final_clone)
            connection.rollback()
        with closing(connect(source)) as connection:
            final_source = state(connection)
            assert_preserved(before, final_source)
            connection.rollback()
        report["source_unchanged"] = True
        report["clone_public_unchanged_by_tests"] = True
        if hashlib.sha256(backup.read_bytes()).hexdigest() != report["backup_sha256"]:
            raise RuntimeError("Backup checksum changed.")
        stage("All clone tests passed. Original database and clone public records verified unchanged.")
        save()
        print(json.dumps(dict(backup=str(backup), sha256=report["backup_sha256"], clone=clone_name,
                              verification=str(directory / "verification.json"), tests=len(report["clone_tests_passed"])), indent=2))
    except Exception as error:
        report["failure"] = type(error).__name__ + ": operation stopped; inspect guards and retained artifacts."
        save()
        print(json.dumps(dict(status="stopped", failure_type=type(error).__name__, verification=str(directory / "verification.json"))), flush=True)
        raise SystemExit(1) from None


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    main()
