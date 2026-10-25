"""Correlation policy baselines and delivery-identity audit.

Uses only fresh SQLite in-memory databases. The backend route is loaded under
an isolated module name with dotenv loading, DB initialization and startup DDL
mocked. No configured PostgreSQL connection, live records, or HTTP are used.
Duplicate delivery tests document the current limitation, not a deduplication fix.
"""

import contextlib
import importlib.util
import io
import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from flask import Flask

from backend.correlation import engine
from database.db import db
from database.models import Detection, Incident


T = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self.app = Flask("correlation_baseline")
        self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.init_app(self.app)
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        self.addCleanup(self.close_database)

    def close_database(self):
        db.session.remove()
        db.engine.dispose()
        self.context.pop()

    def add(self, seconds=0, **changes):
        values = dict(node="web_node", source_ip="192.0.2.10", prediction=0,
                      attack_type="test", ml_confidence=.1, risk_score=10,
                      triggered_rules=[], timestamp=T + timedelta(seconds=seconds))
        values.update(changes)
        detection = Detection(**values)
        db.session.add(detection)
        db.session.flush()
        return detection

    def test_windows_and_weights_unchanged(self):
        self.assertEqual((engine.ACTIVE_WINDOW_MINUTES, engine.HISTORY_WINDOW_MINUTES), (10, 60))
        self.assertEqual(engine.WEIGHTS, {
            "LOW_RISK_NODE": 3, "MEDIUM_RISK_NODE": 10, "HIGH_RISK_NODE": 20,
            "CRITICAL_RISK_NODE": 35, "NODE_RULE_EVIDENCE": 15,
            "REPEATED_ACTIVITY": 15, "TWO_NODES": 20, "THREE_NODES": 35,
            "MULTI_STAGE_PATTERN": 25, "HISTORY_SUSPICIOUS": 10,
        })

    def test_active_window_includes_exact_lower_boundary(self):
        self.add(-600.000001)
        boundary = self.add(-600)
        current = self.add()
        found = engine._get_recent_detections(current.source_ip, T, 10)
        self.assertEqual([item.id for item in found], [boundary.id, current.id])

    def test_history_includes_exact_lower_boundary(self):
        self.add(-3600.000001)
        boundary = self.add(-3600)
        current = self.add()
        found = engine._get_recent_detections(current.source_ip, T, 60)
        self.assertEqual([item.id for item in found], [boundary.id, current.id])

    def test_future_relative_to_reference_is_excluded(self):
        self.add(.000001, node="network_node", risk_score=100)
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertEqual(result["detection_ids"], [current.id])
        self.assertEqual(result["correlation_risk_score"], 3)

    def test_other_source_ip_is_excluded(self):
        self.add(source_ip="192.0.2.11", node="network_node", risk_score=100)
        current = self.add()
        self.assertEqual(engine.correlate_detection(current)["detection_ids"], [current.id])

    def test_query_orders_by_event_time_not_insert_order(self):
        later = self.add(-1)
        earlier = self.add(-2)
        current = self.add()
        result = engine._get_recent_detections(current.source_ip, T, 10)
        self.assertEqual([item.id for item in result], [earlier.id, later.id, current.id])

    def test_benign_noise_is_ignored(self):
        current = self.add(risk_score=0)
        result = engine.correlate_detection(current)
        self.assertEqual((result["event_count"], result["correlation_risk_score"],
                          result["correlated"]), (0, 0, False))

    def test_prediction_or_rule_keeps_low_risk_evidence(self):
        predicted = self.add(-1, prediction=1, risk_score=0)
        ruled = self.add(risk_score=0, triggered_rules=["TEST"])
        result = engine.correlate_detection(ruled)
        self.assertEqual(result["detection_ids"], [predicted.id, ruled.id])
        self.assertEqual(result["correlation_risk_score"], 15)

    def test_risk_weight_boundaries(self):
        for risk, points in [(0, 0), (9.99, 0), (10, 3), (19.99, 3),
                             (20, 10), (49.99, 10), (50, 20), (79.99, 20), (80, 35), (100, 35)]:
            with self.subTest(risk=risk):
                self.assertEqual(engine._risk_weight(risk), points)

    def test_severity_boundaries(self):
        for score, severity in [(0, "LOW"), (29.99, "LOW"), (30, "MEDIUM"),
                                (59.99, "MEDIUM"), (60, "HIGH"), (79.99, "HIGH"), (80, "CRITICAL")]:
            with self.subTest(score=score):
                self.assertEqual(engine._severity_from_score(score), severity)

    def test_strongest_risk_contributes_once_per_node(self):
        self.add(-1, risk_score=50)
        current = self.add(risk_score=80)
        result = engine.correlate_detection(current)
        self.assertEqual(result["correlation_risk_score"], 35)
        self.assertEqual(result["node_summaries"]["web_node"]["strongest_detection_id"], current.id)

    def test_duplicate_rule_names_do_not_multiply_rule_bonus(self):
        self.add(-1, triggered_rules=["W1", "W1"])
        current = self.add(triggered_rules=["W1", "W2"])
        result = engine.correlate_detection(current)
        self.assertEqual(result["triggered_rules"], ["W1", "W2"])
        self.assertEqual(result["correlation_risk_score"], 18)

    def test_genuine_repeated_events_receive_one_repetition_bonus(self):
        self.add(-2)
        second = self.add(-1)
        self.assertEqual(engine.correlate_detection(second)["correlation_risk_score"], 3)
        third = self.add()
        self.assertEqual(engine.correlate_detection(third)["correlation_risk_score"], 18)
        fourth = self.add(1)
        self.assertEqual(engine.correlate_detection(fourth)["correlation_risk_score"], 18)

    def test_identical_contents_with_distinct_record_ids_are_not_deduplicated(self):
        records = [self.add() for _ in range(3)]
        self.assertEqual(len({record.id for record in records}), 3)
        result = engine.correlate_detection(records[-1])
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["correlation_risk_score"], 18)

    def test_two_nodes_keep_cross_node_bonus_and_qualification(self):
        self.add(-1, node="network_node")
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertEqual(result["correlation_risk_score"], 26)
        self.assertEqual(result["severity"], "LOW")
        self.assertTrue(result["correlated"])

    def test_three_nodes_keep_bonus_without_attack_chain(self):
        self.add(-2, node="authentication_node")
        self.add(-1, node="network_node")
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertEqual(result["correlation_risk_score"], 44)
        self.assertFalse(result["multi_stage_attack"])

    def test_attack_chain_uses_timestamp_order_even_if_delivered_out_of_order(self):
        self.add(-1, node="authentication_node")
        self.add(-2, node="network_node")
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertTrue(result["multi_stage_attack"])
        self.assertEqual(result["correlation_risk_score"], 69)

    def test_attack_chain_requires_auth_after_network(self):
        self.add(-2, node="authentication_node")
        self.add(-1, node="network_node")
        current = self.add()
        self.assertFalse(engine.correlate_detection(current)["multi_stage_attack"])

    def test_single_node_score_can_qualify(self):
        current = self.add(risk_score=80)
        result = engine.correlate_detection(current)
        self.assertTrue(result["correlated"])
        self.assertEqual(result["node_count"], 1)

    def test_single_node_qualification_boundary_is_30(self):
        self.add(-601)
        at_boundary = self.add(risk_score=50)
        result = engine.correlate_detection(at_boundary)
        self.assertEqual(result["correlation_risk_score"], 30)
        self.assertTrue(result["correlated"])
        self.add(-601, source_ip="192.0.2.11")
        below = self.add(source_ip="192.0.2.11", risk_score=20)
        result = engine.correlate_detection(below)
        self.assertEqual(result["correlation_risk_score"], 20)
        self.assertFalse(result["correlated"])

    def test_history_bonus_is_separate_from_active_evidence(self):
        history = self.add(-601, triggered_rules=["OLD"])
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertEqual(result["correlation_risk_score"], 13)
        self.assertEqual(result["detection_ids"], [current.id])
        self.assertNotIn(history.id, result["detection_ids"])
        self.assertEqual(result["triggered_rules"], [])

    def test_exact_active_boundary_is_not_also_historical_bonus(self):
        self.add(-600)
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertEqual((result["event_count"], result["correlation_risk_score"]), (2, 3))

    def test_exact_history_boundary_still_adds_bonus(self):
        self.add(-3600)
        current = self.add()
        self.assertEqual(engine.correlate_detection(current)["correlation_risk_score"], 13)

    def test_expired_history_does_not_add_bonus(self):
        self.add(-3601)
        current = self.add()
        self.assertEqual(engine.correlate_detection(current)["correlation_risk_score"], 3)

    def test_benign_history_does_not_add_bonus(self):
        self.add(-601, risk_score=0)
        current = self.add()
        self.assertEqual(engine.correlate_detection(current)["correlation_risk_score"], 3)

    def test_many_historical_events_add_only_one_bonus(self):
        for seconds in [-601, -602, -603]:
            self.add(seconds)
        current = self.add()
        self.assertEqual(engine.correlate_detection(current)["correlation_risk_score"], 13)

    def test_historical_chain_does_not_become_active_chain(self):
        self.add(-602, node="network_node")
        self.add(-601, node="authentication_node")
        current = self.add()
        result = engine.correlate_detection(current)
        self.assertFalse(result["multi_stage_attack"])
        self.assertEqual(result["correlation_risk_score"], 13)

    def test_score_is_capped_at_100(self):
        self.add(-2, node="network_node", risk_score=100, triggered_rules=["N"])
        self.add(-1, node="authentication_node", risk_score=100, triggered_rules=["A"])
        current = self.add(risk_score=100, triggered_rules=["W"])
        result = engine.correlate_detection(current)
        self.assertEqual(result["correlation_risk_score"], 100)
        self.assertEqual(result["severity"], "CRITICAL")

    def test_recorrelating_same_stored_record_does_not_add_evidence(self):
        current = self.add(triggered_rules=["W"])
        first = engine.correlate_detection(current)
        self.assertEqual(engine.correlate_detection(current), first)
        self.assertEqual(Detection.query.count(), 1)

    def test_future_reference_is_event_time_not_wall_clock(self):
        # Characterize existing behavior; rejecting client clock skew needs
        # an ingestion policy decision, not a scoring change here.
        current = self.add(timestamp=datetime(2099, 1, 1, tzinfo=timezone.utc))
        result = engine.correlate_detection(current)
        self.assertEqual(result["detection_ids"], [current.id])
        self.assertEqual(result["correlation_risk_score"], 3)


class DeliveryIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / "backend" / "app.py"
        spec = importlib.util.spec_from_file_location("isolated_correlation_backend", path)
        module = importlib.util.module_from_spec(spec)
        # Never import the configured backend normally: its startup calls
        # create_all(). Replace all connection setup during this isolated load.
        with patch("dotenv.load_dotenv"), patch.object(db, "init_app"), \
                patch.object(db, "create_all"), patch.dict(os.environ, {
                    "DB_USER": "audit", "DB_PASSWORD": "audit", "DB_HOST": "127.0.0.1",
                    "DB_PORT": "1", "DB_NAME": "unused_audit",
                }):
            spec.loader.exec_module(module)
        cls.receive_detection = staticmethod(module.receive_detection)

    def setUp(self):
        self.app = Flask("delivery_identity_baseline")
        self.app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
        db.init_app(self.app)
        self.app.add_url_rule("/api/detections", view_func=self.receive_detection, methods=["POST"])
        self.context = self.app.app_context()
        self.context.push()
        db.create_all()
        self.addCleanup(self.close_database)
        self.client = self.app.test_client()

    def close_database(self):
        db.session.remove()
        db.engine.dispose()
        self.context.pop()

    def deliver(self, **changes):
        payload = dict(node="web_node", source_ip="192.0.2.10", prediction=0,
                       attack_type="test", ml_confidence=.1, risk_score=10,
                       triggered_rules=["W"], timestamp=T.isoformat())
        payload.update(changes)
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post("/api/detections", json=payload)
        self.assertEqual(response.status_code, 201)
        return response.json

    def test_record_id_is_new_for_each_delivery(self):
        first, second = self.deliver(), self.deliver()
        self.assertNotEqual(first["detection"]["id"], second["detection"]["id"])
        self.assertEqual(Detection.query.count(), 2)
        self.assertIsNone(first["detection"].get("event_id"))

    def test_replayed_payload_can_inflate_score_and_create_incident(self):
        # Known replay supplied by this test; the application cannot know
        # whether these are retries or three genuine identical observations.
        first, second, third = self.deliver(), self.deliver(), self.deliver()
        self.assertEqual([item["correlation"]["correlation_risk_score"]
                          for item in [first, second, third]], [18, 18, 33])
        self.assertIsNone(first["incident"])
        self.assertIsNone(second["incident"])
        self.assertIsNotNone(third["incident"])
        self.assertEqual((Detection.query.count(), Incident.query.count()), (3, 1))

    def test_event_id_prevents_repeated_delivery(self):
        from uuid import uuid4
        event_id = str(uuid4())
        first = self.deliver(event_id=event_id)
        payload = dict(node="web_node", source_ip="192.0.2.10", prediction=0,
                       attack_type="test", ml_confidence=.1, risk_score=10,
                       triggered_rules=["W"], timestamp=T.isoformat(), event_id=event_id)
        with contextlib.redirect_stdout(io.StringIO()):
            response = self.client.post("/api/detections", json=payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(first["detection"]["id"], response.json["detection"]["id"])
        self.assertEqual(Detection.query.count(), 1)


if __name__ == "__main__":
    unittest.main()
