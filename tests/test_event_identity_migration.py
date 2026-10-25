"""PostgreSQL DDL tests. Run only via the fresh-cluster test runner."""

import os
import unittest
from uuid import uuid4

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from database.migrate_event_identity import upgrade


@unittest.skipUnless(os.environ.get("SOC_TEST_POSTGRES_URL"), "Requires isolated PostgreSQL runner")
class PostgreSQLMigrationTests(unittest.TestCase):
    def setUp(self):
        self.schema = "soc_test_" + uuid4().hex
        self.admin = create_engine(os.environ["SOC_TEST_POSTGRES_URL"])
        with self.admin.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{self.schema}"'))
        self.engine = create_engine(os.environ["SOC_TEST_POSTGRES_URL"],
                                   connect_args={"options": f"-csearch_path={self.schema}"})
        self.addCleanup(self.cleanup)
        with self.engine.begin() as conn:
            conn.execute(text("""CREATE TABLE detections (
                id SERIAL PRIMARY KEY, node VARCHAR(50) NOT NULL, source_ip VARCHAR(45) NOT NULL,
                prediction INTEGER NOT NULL, attack_type VARCHAR(100) NOT NULL,
                ml_confidence FLOAT NOT NULL, risk_score FLOAT NOT NULL,
                triggered_rules JSON NOT NULL, timestamp TIMESTAMPTZ NOT NULL)"""))
            conn.execute(text("""INSERT INTO detections
                (node, source_ip, prediction, attack_type, ml_confidence, risk_score, triggered_rules, timestamp)
                VALUES ('web_node', '192.0.2.10', 0, 'test', 0.1, 10, '["W"]', '2026-01-01T12:00:00Z')"""))

    def cleanup(self):
        self.engine.dispose()
        with self.admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{self.schema}" CASCADE'))
        self.admin.dispose()

    def test_migration_preserves_old_records_and_is_rerunnable(self):
        with self.engine.begin() as conn:
            before = dict(conn.execute(text("SELECT * FROM detections")).mappings().one())
            upgrade(conn)
            upgrade(conn)
            after = dict(conn.execute(text("SELECT * FROM detections")).mappings().one())
            self.assertEqual({name: after[name] for name in before}, before)
            for name in ["event_id", "canonical_payload", "ingestion_result"]:
                self.assertIsNone(after[name])
            columns = {item["name"]: item for item in inspect(conn).get_columns("detections")}
            self.assertTrue(columns["event_id"]["nullable"])
            self.assertEqual(str(columns["event_id"]["type"]), "UUID")

    def test_nonnull_key_is_unique_but_legacy_nulls_and_other_nodes_allowed(self):
        event_id = str(uuid4())
        insert = text("""INSERT INTO detections
            (node, source_ip, prediction, attack_type, ml_confidence, risk_score, triggered_rules, timestamp, event_id)
            VALUES (:node, '192.0.2.10', 0, 'test', 0.1, 10, '[]', '2026-01-01T12:00:00Z', :event_id)""")
        with self.engine.begin() as conn:
            upgrade(conn)
            conn.execute(insert, dict(node="web_node", event_id=None))
            conn.execute(insert, dict(node="web_node", event_id=event_id))
            conn.execute(insert, dict(node="network_node", event_id=event_id))
        with self.assertRaises(IntegrityError):
            with self.engine.begin() as conn:
                conn.execute(insert, dict(node="web_node", event_id=event_id))
        with self.engine.connect() as conn:
            self.assertEqual(conn.execute(text("SELECT count(*) FROM detections")).scalar_one(), 4)

    def test_failed_migration_ddl_rolls_back(self):
        with self.assertRaises(RuntimeError):
            with self.engine.begin() as conn:
                upgrade(conn)
                raise RuntimeError("controlled failure before commit")
        with self.engine.connect() as conn:
            names = {item["name"] for item in inspect(conn).get_columns("detections")}
            self.assertNotIn("event_id", names)
            self.assertEqual(conn.execute(text("SELECT count(*) FROM detections")).scalar_one(), 1)

    def test_application_can_ingest_and_replay_after_migration(self):
        from flask import Flask
        from database.db import db
        from database.models import Incident
        from test_idempotency import load_backend, payload
        with self.engine.begin() as conn:
            Incident.__table__.create(conn)
            upgrade(conn)
        backend = load_backend()
        app = Flask("migrated_schema_identity_test")
        app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["SOC_TEST_POSTGRES_URL"]
        app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {"connect_args": {"options": f"-csearch_path={self.schema}"}}
        db.init_app(app)
        app.add_url_rule("/api/detections", view_func=backend.receive_detection, methods=["POST"])
        try:
            data = payload(source_ip="192.0.2.20")
            with app.test_client() as client:
                first = client.post("/api/detections", json=data)
                repeated = client.post("/api/detections", json=data)
            self.assertEqual(first.status_code, 201, first.json)
            self.assertEqual(repeated.status_code, 200, repeated.json)
            self.assertEqual(first.json["detection"], repeated.json["detection"])
            with self.engine.connect() as conn:
                self.assertEqual(conn.execute(text("SELECT count(*) FROM detections")).scalar_one(), 2)
        finally:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()

    def test_incompatible_existing_column_rolls_back_other_additions(self):
        with self.engine.begin() as conn:
            conn.execute(text("ALTER TABLE detections ADD COLUMN event_id TEXT NULL"))
        with self.assertRaises(RuntimeError):
            with self.engine.begin() as conn:
                upgrade(conn)
        with self.engine.connect() as conn:
            names = {item["name"] for item in inspect(conn).get_columns("detections")}
            self.assertNotIn("canonical_payload", names)
            self.assertEqual(conn.execute(text("SELECT count(*) FROM detections")).scalar_one(), 1)

    def test_wrong_named_constraint_is_rejected_without_record_changes(self):
        with self.engine.begin() as conn:
            conn.execute(text("ALTER TABLE detections ADD CONSTRAINT uq_detections_node_event_id UNIQUE (node)"))
        with self.assertRaises(RuntimeError):
            with self.engine.begin() as conn:
                upgrade(conn)
        with self.engine.connect() as conn:
            self.assertNotIn("event_id", {item["name"] for item in inspect(conn).get_columns("detections")})
            self.assertEqual(conn.execute(text("SELECT count(*) FROM detections")).scalar_one(), 1)

    def test_nulls_not_distinct_constraint_is_rejected(self):
        with self.engine.begin() as conn:
            conn.execute(text("ALTER TABLE detections ADD COLUMN event_id UUID NULL"))
            conn.execute(text("ALTER TABLE detections ADD CONSTRAINT uq_detections_node_event_id UNIQUE NULLS NOT DISTINCT (node, event_id)"))
        with self.assertRaises(RuntimeError):
            with self.engine.begin() as conn:
                upgrade(conn)
        with self.engine.connect() as conn:
            self.assertNotIn("canonical_payload", {item["name"] for item in inspect(conn).get_columns("detections")})

    def test_backup_archive_restores_legacy_rows_and_sequence_in_separate_database(self):
        import hashlib
        from pathlib import Path
        import shutil
        import subprocess
        import tempfile
        from sqlalchemy.engine import make_url
        url = make_url(os.environ["SOC_TEST_POSTGRES_URL"])
        self.assertTrue(url.database.startswith("soc_phase5_test_"))
        name = "soc_restore_test_" + uuid4().hex
        binary_dir = os.environ.get("SOC_TEST_POSTGRES_BIN")
        dump = str(Path(binary_dir) / "pg_dump.exe") if binary_dir else shutil.which("pg_dump")
        restore = str(Path(binary_dir) / "pg_restore.exe") if binary_dir else shutil.which("pg_restore")
        self.assertTrue(dump and restore, "Backup verification requires PostgreSQL client tools")
        flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        with self.engine.connect() as conn:
            before = dict(conn.execute(text("SELECT * FROM detections")).mappings().one())
        restored = None
        created = False
        try:
            with tempfile.TemporaryDirectory(prefix="soc-backup-test-") as directory:
                target = (Path(directory).resolve() / "controlled.dump").resolve()
                self.assertEqual(target.parent, Path(directory).resolve())
                subprocess.run([dump, "--dbname", str(url), "--format=custom", "--schema", self.schema,
                                "--file", str(target)], check=True, capture_output=True, creationflags=flags)
                checksum = hashlib.sha256(target.read_bytes()).hexdigest()
                listing = subprocess.run([restore, "--list", str(target)], check=True, capture_output=True,
                                         creationflags=flags, text=True)
                self.assertIn("TABLE DATA", listing.stdout)
                with self.admin.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                    conn.execute(text(f'CREATE DATABASE "{name}" TEMPLATE template0'))
                created = True
                verify_url = url.set(database=name)
                subprocess.run([restore, "--dbname", str(verify_url), "--no-owner", "--no-privileges",
                                "--exit-on-error", "--single-transaction", str(target)],
                               check=True, capture_output=True, creationflags=flags)
                self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), checksum)
                restored = create_engine(verify_url, connect_args={"options": f"-csearch_path={self.schema}"})
                with restored.connect() as conn:
                    after = dict(conn.execute(text("SELECT * FROM detections")).mappings().one())
                    self.assertEqual(after, before)
                    self.assertGreaterEqual(conn.execute(text("SELECT last_value FROM detections_id_seq")).scalar_one(), after["id"])
        finally:
            if restored is not None:
                restored.dispose()
            if created:
                with self.admin.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                    conn.execute(text(f'DROP DATABASE "{name}"'))


if __name__ == "__main__":
    unittest.main()
