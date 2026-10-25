"""Atomic ingestion and replay tests; PostgreSQL tests use an explicit test URL.

SOC_TEST_POSTGRES_URL is set only by run_postgres_tests.py for a fresh cluster.
Each PostgreSQL test also uses a separate randomly named schema.
"""

import importlib.util
import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from unittest.mock import patch

from flask import Flask
from sqlalchemy import create_engine, text

from database.db import db
from database.models import Detection, Incident


def load_backend():
    spec = importlib.util.spec_from_file_location(
        "isolated_identity_backend", Path(__file__).resolve().parents[1] / "backend/app.py"
    )
    module = importlib.util.module_from_spec(spec)
    with patch("dotenv.load_dotenv"), patch.object(db, "init_app"), patch.object(db, "create_all"), \
            patch.dict(os.environ, dict(DB_USER="audit", DB_PASSWORD="audit", DB_HOST="127.0.0.1",
                                        DB_PORT="1", DB_NAME="unused_audit")):
        spec.loader.exec_module(module)
    return module


def payload(**changes):
    return dict(dict(node="web_node", source_ip="192.0.2.10", prediction=0,
                     attack_type="test", ml_confidence=.1, risk_score=10,
                     triggered_rules=["W"], timestamp="2026-01-01T12:00:00Z",
                     event_id=str(uuid4())), **changes)


class IdentityCases:
    @classmethod
    def setUpClass(cls):
        cls.backend = load_backend()

    def setUp(self):
        self.app = Flask("identity_test")
        self.admin = None
        if getattr(self, "postgres", False):
            self.schema = "soc_test_" + uuid4().hex
            self.admin = create_engine(os.environ["SOC_TEST_POSTGRES_URL"])
            with self.admin.begin() as conn:
                conn.execute(text(f'CREATE SCHEMA "{self.schema}"'))
            self.app.config["SQLALCHEMY_DATABASE_URI"] = os.environ["SOC_TEST_POSTGRES_URL"]
            self.app.config["SQLALCHEMY_ENGINE_OPTIONS"] = {
                "connect_args": {"options": f"-csearch_path={self.schema}"}, "pool_size": 12,
            }
        else:
            self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.init_app(self.app)
        self.app.add_url_rule("/api/detections", view_func=self.backend.receive_detection, methods=["POST"])
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        self.addCleanup(self.close_database)
        self.client = self.app.test_client()

    def close_database(self):
        db.session.remove()
        db.engine.dispose()
        self.context.pop()
        if self.admin is not None:
            with self.admin.begin() as conn:
                conn.execute(text(f'DROP SCHEMA "{self.schema}" CASCADE'))
            self.admin.dispose()

    def post(self, data, status=201):
        response = self.client.post("/api/detections", json=data)
        self.assertEqual(response.status_code, status, response.json)
        return response.json

    def test_first_delivery_stores_identity_and_result(self):
        data = payload()
        result = self.post(data)
        self.assertEqual(result["detection"]["event_id"], data["event_id"])
        self.assertEqual(result["correlation"]["correlation_risk_score"], 18)
        self.assertEqual(Detection.query.count(), 1)

    def test_repeated_delivery_does_not_add_evidence(self):
        data = payload()
        first = self.post(data)
        for _ in range(3):
            repeated = self.post(data, 200)
            self.assertEqual(repeated["correlation"], first["correlation"])
            self.assertEqual(repeated["detection"], first["detection"])
            self.assertEqual(repeated["incident"], first["incident"])
        self.assertEqual((Detection.query.count(), Incident.query.count()), (1, 0))

    def test_three_genuine_identical_events_are_counted(self):
        results = [self.post(payload()) for _ in range(3)]
        self.assertEqual([item["correlation"]["correlation_risk_score"] for item in results], [18, 18, 33])
        self.assertEqual((Detection.query.count(), Incident.query.count()), (3, 1))

    def test_legacy_clients_remain_non_idempotent(self):
        data = payload()
        del data["event_id"]
        results = [self.post(data) for _ in range(3)]
        self.assertEqual([item["correlation"]["correlation_risk_score"] for item in results], [18, 18, 33])
        self.assertEqual(Detection.query.count(), 3)

    def test_null_id_is_legacy(self):
        data = payload(event_id=None)
        self.post(data)
        self.post(data)
        self.assertEqual(Detection.query.count(), 2)

    def test_conflicting_security_fields_return_409(self):
        data = payload()
        original = self.post(data)
        changes = [dict(source_ip="192.0.2.11"), dict(prediction=1), dict(attack_type="other"),
                   dict(ml_confidence=.2), dict(risk_score=20), dict(triggered_rules=["OTHER"]),
                   dict(timestamp="2026-01-01T12:00:01Z"), dict(action="BLOCK"), dict(risk_level="HIGH")]
        for change in changes:
            with self.subTest(change=change):
                self.post(dict(data, **change), 409)
        repeated = self.post(data, 200)
        self.assertEqual(repeated["correlation"], original["correlation"])
        self.assertEqual(Detection.query.count(), 1)

    def test_different_nodes_can_use_same_event_id(self):
        data = payload()
        self.post(data)
        self.post(dict(data, node="network_node"))
        self.assertEqual(Detection.query.count(), 2)

    def test_canonical_equivalents_and_delivery_metadata(self):
        data = payload(triggered_rules=["W2", "W1", "W1"])
        first = self.post(data)
        equivalent = dict(data, timestamp="2026-01-01T17:00:00+05:00",
                          triggered_rules=["W1", "W2"], risk_score=10.0,
                          event_id=data["event_id"].upper(), retry_count=9, delivered_at="later")
        repeated = self.post(equivalent, 200)
        self.assertEqual(repeated["correlation"], first["correlation"])
        self.assertEqual(Detection.query.count(), 1)

    def test_canonical_ipv6_equivalence(self):
        data = payload(source_ip="2001:0db8:0:0:0:0:0:10")
        first = self.post(data)
        repeated = self.post(dict(data, source_ip="2001:db8::10"), 200)
        self.assertEqual(repeated["detection"], first["detection"])

    def test_invalid_event_ids_are_client_errors(self):
        for value in ["bad", "", 123, [], {}]:
            with self.subTest(value=value):
                self.post(payload(event_id=value), 400)
        self.assertEqual(Detection.query.count(), 0)

    def test_snapshot_is_original_even_after_new_events(self):
        first_data = payload()
        first = self.post(first_data)
        self.post(payload())
        self.post(payload())
        repeated = self.post(first_data, 200)
        self.assertEqual(repeated["correlation"], first["correlation"])
        self.assertIsNone(repeated["incident"])
        self.assertEqual((Detection.query.count(), Incident.query.count()), (3, 1))

    def test_replay_does_not_update_existing_incident(self):
        data = payload(risk_score=80, prediction=1)
        first = self.post(data)
        incident = Incident.query.one()
        before = incident.to_dict()
        db.session.rollback()
        repeated = self.post(data, 200)
        self.assertEqual(repeated["incident"], first["incident"])
        self.assertEqual(Incident.query.one().to_dict(), before)

    def test_correlation_failure_rolls_back_and_retry_works(self):
        data = payload()
        with patch("backend.ingestion.correlate_detection", side_effect=RuntimeError("controlled failure")):
            self.post(data, 500)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (0, 0))
        db.session.rollback()
        self.post(data)

    def test_incident_failure_after_insert_rolls_back_everything(self):
        from backend.incidents.manager import create_or_update_incident
        def fail_after_write(*args):
            create_or_update_incident(*args)
            db.session.flush()
            raise RuntimeError("controlled post-incident failure")
        data = payload(risk_score=80, prediction=1)
        with patch("backend.ingestion.create_or_update_incident", side_effect=fail_after_write):
            self.post(data, 500)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (0, 0))
        db.session.rollback()
        self.post(data)

    def test_failed_update_preserves_existing_incident(self):
        from backend.incidents.manager import create_or_update_incident
        self.post(payload(risk_score=80, prediction=1))
        before = Incident.query.one().to_dict()
        db.session.rollback()
        def fail_after_update(*args):
            create_or_update_incident(*args)
            db.session.flush()
            raise RuntimeError("controlled update failure")
        with patch("backend.ingestion.create_or_update_incident", side_effect=fail_after_update):
            self.post(payload(risk_score=90, prediction=1), 500)
        self.assertEqual(Incident.query.one().to_dict(), before)
        self.assertEqual(Detection.query.count(), 1)

    def test_new_genuine_events_still_update_existing_incident(self):
        first = self.post(payload(risk_score=80, prediction=1))
        second = self.post(payload(risk_score=80, prediction=1))
        self.assertEqual(first["incident"]["id"], second["incident"]["id"])
        self.assertEqual(len(second["incident"]["detection_ids"]), 2)
        self.assertEqual(Incident.query.count(), 1)

    def test_commit_failure_rolls_back_insertion_and_incident(self):
        data = payload(risk_score=80, prediction=1)
        with patch.object(db.session, "commit", side_effect=RuntimeError("controlled commit failure")):
            self.post(data, 500)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (0, 0))
        db.session.rollback()
        self.post(data)

    def test_real_ingestion_keeps_active_history_and_future_boundaries(self):
        from datetime import timedelta
        from backend.correlation.engine import _get_recent_detections
        reference = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
        for seconds in [-3601, -3600, -601, -600, 1]:
            self.post(payload(timestamp=(reference + timedelta(seconds=seconds)).isoformat()))
        current = self.post(payload())
        self.assertEqual(current["correlation"]["event_count"], 2)
        self.assertEqual(current["correlation"]["correlation_risk_score"], 28)
        self.assertEqual(len(_get_recent_detections("192.0.2.10", reference, 10)), 2)
        self.assertEqual(len(_get_recent_detections("192.0.2.10", reference, 60)), 4)


class SQLiteIdentityTests(IdentityCases, unittest.TestCase):
    pass


@unittest.skipUnless(os.environ.get("SOC_TEST_POSTGRES_URL"), "Run tests/run_postgres_tests.py for isolated PostgreSQL")
class PostgreSQLIdentityTests(IdentityCases, unittest.TestCase):
    postgres = True

    def test_concurrent_duplicate_submissions(self):
        import threading
        barrier = threading.Barrier(8)
        data = payload(risk_score=80, prediction=1)
        def send(_):
            with self.app.test_client() as client:
                barrier.wait(timeout=15)
                response = client.post("/api/detections", json=data)
                return response.status_code, response.json
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(send, range(8)))
        self.assertEqual(sorted(status for status, _ in results), [200] * 7 + [201])
        self.assertEqual(len({body["detection"]["id"] for _, body in results}), 1)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (1, 1))

    def test_concurrent_genuine_events_share_one_incident(self):
        import threading
        barrier = threading.Barrier(6)
        def send(_):
            with self.app.test_client() as client:
                barrier.wait(timeout=15)
                response = client.post("/api/detections", json=payload(risk_score=80, prediction=1))
                return response.status_code
        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual(list(pool.map(send, range(6))), [201] * 6)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (6, 1))
        self.assertEqual(len(Incident.query.one().detection_ids), 6)

    def test_concurrent_conflicting_sources_have_one_winner(self):
        import threading
        barrier = threading.Barrier(6)
        data = payload(risk_score=80, prediction=1)
        def send(index):
            with self.app.test_client() as client:
                barrier.wait(timeout=15)
                response = client.post("/api/detections", json=dict(data, source_ip=f"192.0.2.{index + 1}"))
                return response.status_code
        with ThreadPoolExecutor(max_workers=6) as pool:
            self.assertEqual(sorted(pool.map(send, range(6))), [201] + [409] * 5)
        self.assertEqual((Detection.query.count(), Incident.query.count()), (1, 1))


if __name__ == "__main__":
    unittest.main()
