"""Phase 6A checks. All database work is isolated; no .env is loaded."""

import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from flask import Flask
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.exc import IntegrityError, OperationalError

from database.db import db
from database.models import Detection, Incident
from test_idempotency import IdentityCases, payload


def import_backend(**changes):
    values = dict(DB_USER="audit", DB_PASSWORD="audit", DB_HOST="127.0.0.1", DB_PORT="1", DB_NAME="unused_audit")
    values.update(changes)
    spec = importlib.util.spec_from_file_location("reliability_backend_import", Path(__file__).resolve().parents[1] / "backend/app.py")
    module = importlib.util.module_from_spec(spec)
    with patch.dict(os.environ, values), patch("dotenv.load_dotenv"), \
            patch.object(Engine, "connect", side_effect=AssertionError("Import must not connect")) as connect, \
            patch.object(db, "create_all", side_effect=AssertionError("Import must not create tables")) as ddl:
        spec.loader.exec_module(module)
        connect.assert_not_called()
        ddl.assert_not_called()
    return module


class StartupTests(unittest.TestCase):
    def test_import_configures_engine_without_connection_or_ddl(self):
        module = import_backend()
        with module.app.app_context():
            db.engine.dispose()

    def test_reserved_characters_in_credentials_are_preserved(self):
        # Synthetic credentials only; never read actual configuration.
        password = "synthetic:p@ss/w?#%"
        with patch.object(db, "init_app"):
            module = import_backend(DB_PASSWORD=password)
        url = make_url(module.app.config["SQLALCHEMY_DATABASE_URI"])
        self.assertEqual(url.password, password)
        self.assertEqual(url.host, "127.0.0.1")
        self.assertEqual(url.database, "unused_audit")

    def test_pool_pre_ping_is_enabled_without_connecting_at_startup(self):
        with patch.object(db, "init_app"):
            module = import_backend()
        self.assertTrue(module.app.config["SQLALCHEMY_ENGINE_OPTIONS"].get("pool_pre_ping", False))


class HealthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with patch.object(db, "init_app"):
            cls.backend = import_backend()

    def setUp(self):
        self.app = Flask("isolated_health_test")
        self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.init_app(self.app)
        self.app.add_url_rule("/health", view_func=self.backend.health_check)
        self.client = self.app.test_client()

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()

    def test_health_executes_a_real_database_probe(self):
        with self.app.app_context(), patch.object(db.engine, "connect", wraps=db.engine.connect) as connect:
            response = self.client.get("/health")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json["database"], "connected")
            connect.assert_called_once()

    def test_health_returns_json_503_without_connection_error_details(self):
        with self.app.app_context(), patch.object(db.engine, "connect", side_effect=OperationalError(
            "synthetic secret connection text", {}, Exception("controlled outage")
        )):
            response = self.client.get("/health")
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json["database"], "unavailable")
            self.assertNotIn("secret", response.get_data(as_text=True))

    def test_health_does_not_commit_or_rollback_an_ingestion_session(self):
        with self.app.app_context(), patch.object(db.session, "commit") as commit, \
                patch.object(db.session, "rollback") as rollback:
            self.assertEqual(self.client.get("/health").status_code, 200)
            commit.assert_not_called()
            rollback.assert_not_called()


class ReliabilityCases:
    setUpClass = classmethod(IdentityCases.setUpClass.__func__)
    setUp = IdentityCases.setUp
    close_database = IdentityCases.close_database
    post = IdentityCases.post

    def test_unrelated_integrity_failure_leaves_no_open_session_transaction(self):
        with patch("backend.ingestion.correlate_detection", side_effect=IntegrityError(
            "controlled constraint failure", {}, Exception("controlled")
        )):
            self.post(payload(), 500)
        self.assertFalse(db.session().in_transaction())
        self.assertEqual((Detection.query.count(), Incident.query.count()), (0, 0))

    def test_nul_text_is_rejected_before_database_access(self):
        for change in [dict(node="web\x00node"), dict(attack_type="bad\x00text"),
                       dict(triggered_rules=["bad\x00rule"]), dict(action="bad\x00action")]:
            with self.subTest(change=change), patch("backend.ingestion._lock_source") as lock:
                self.post(payload(**change), 400)
                lock.assert_not_called()

    def test_invalid_unicode_is_rejected_before_database_access(self):
        with patch("backend.ingestion._lock_source") as lock:
            self.post(payload(attack_type="bad\ud800"), 400)
            lock.assert_not_called()

    def test_malformed_payload_matrix_returns_json_400(self):
        for data in [[], [1], True, "text", {}, payload(prediction=[]), payload(ml_confidence=None),
                     payload(risk_score=float("nan")), payload(timestamp=None), payload(triggered_rules={})]:
            with self.subTest(data=data):
                response = self.client.post("/api/detections", json=data)
                self.assertEqual(response.status_code, 400)
                self.assertIsInstance(response.json["error"], str)

    def test_legacy_record_without_event_id_is_readable_and_correlates(self):
        from datetime import datetime, timezone
        row = Detection(node="web_node", source_ip="192.0.2.10", prediction=0,
                        attack_type="legacy", ml_confidence=.1, risk_score=10, triggered_rules=["W"],
                        timestamp=datetime(2026, 1, 1, 12, tzinfo=timezone.utc))
        db.session.add(row)
        db.session.commit()
        old_id = row.id
        self.assertIsNone(row.to_dict()["event_id"])
        db.session.rollback()
        result = self.post(payload())
        self.assertIn(old_id, result["correlation"]["detection_ids"])
        self.assertIsNone(db.session.get(Detection, old_id).canonical_payload)

    def test_incident_status_and_verdict_survive_genuine_updates(self):
        self.post(payload(risk_score=80, prediction=1))
        incident = Incident.query.one()
        incident.status = "INVESTIGATING"
        incident.verdict = "TRUE_POSITIVE"
        db.session.commit()
        result = self.post(payload(risk_score=80, prediction=1))
        self.assertEqual(result["incident"]["status"], "INVESTIGATING")
        self.assertEqual(result["incident"]["verdict"], "TRUE_POSITIVE")

    def test_resolved_incident_is_not_reused(self):
        first = self.post(payload(risk_score=80, prediction=1))
        Incident.query.one().status = "RESOLVED"
        db.session.commit()
        second = self.post(payload(risk_score=80, prediction=1))
        self.assertNotEqual(first["incident"]["id"], second["incident"]["id"])

    def test_stale_processing_window_creates_another_incident(self):
        from datetime import datetime, timedelta, timezone
        first = self.post(payload(risk_score=80, prediction=1))
        Incident.query.one().last_updated = datetime.now(timezone.utc) - timedelta(minutes=11)
        db.session.commit()
        second = self.post(payload(risk_score=80, prediction=1))
        self.assertNotEqual(first["incident"]["id"], second["incident"]["id"])

    def test_latest_severity_can_decrease_with_accumulated_evidence(self):
        self.post(payload(node="network_node", risk_score=80, prediction=1))
        high = self.post(payload(node="authentication_node", risk_score=80, prediction=1))
        self.assertEqual(high["incident"]["severity"], "CRITICAL")
        later = self.post(payload(timestamp="2026-01-01T12:20:00Z", risk_score=50, prediction=1))
        self.assertEqual(later["incident"]["id"], high["incident"]["id"])
        self.assertEqual(later["incident"]["severity"], "MEDIUM")
        self.assertEqual(len(later["incident"]["nodes_involved"]), 3)


class SQLiteReliabilityTests(ReliabilityCases, unittest.TestCase):
    pass


@unittest.skipUnless(os.environ.get("SOC_TEST_POSTGRES_URL"), "Requires isolated PostgreSQL runner")
class PostgreSQLReliabilityTests(ReliabilityCases, unittest.TestCase):
    postgres = True


if __name__ == "__main__":
    unittest.main()
