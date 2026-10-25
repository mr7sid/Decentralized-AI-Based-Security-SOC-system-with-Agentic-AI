"""Dashboard reads of real isolated PostgreSQL records; never loads live .env."""

from datetime import datetime, timedelta, timezone
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import OperationalError

from backend.dashboard import register_dashboard
from database.db import db
from database.models import Detection, Incident
from test_idempotency import IdentityCases, payload

BASE = "/api/dashboard"
RANGE = {"from": "2026-01-01T12:00:00Z", "to": "2026-01-01T15:00:00Z"}


@unittest.skipUnless(os.environ.get("SOC_TEST_POSTGRES_URL"), "Requires isolated PostgreSQL runner")
class DashboardTests(unittest.TestCase):
    postgres = True
    setUpClass = classmethod(IdentityCases.setUpClass.__func__)
    close_database = IdentityCases.close_database
    post = IdentityCases.post

    def setUp(self):
        target = make_url(os.environ["SOC_TEST_POSTGRES_URL"])
        if (target.host != "127.0.0.1" or target.port == 5432
                or not target.database.startswith("soc_phase5_test_")):
            raise RuntimeError("Dashboard tests require the isolated PostgreSQL runner target.")
        IdentityCases.setUp(self)
        register_dashboard(self.app)
        self.app.config.update(DASHBOARD_NODE_URLS={}, DASHBOARD_FRONTEND_ORIGINS=("http://localhost:5173",))
        self.time = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)
        self.rows = []
        for index, node in enumerate(["authentication_node", "network_node", "web_node", "web_node"]):
            row = Detection(node=node, source_ip=f"192.0.2.{index + 1}", event_id=None if index == 0 else str(uuid4()),
                prediction=index % 2, attack_type="percent%_test" if index == 0 else "scan",
                ml_confidence=.5, risk_score=index * 25, triggered_rules=[] if index == 0 else ["R1"],
                timestamp=self.time + timedelta(hours=index))
            db.session.add(row)
            self.rows.append(row)
        db.session.flush()
        self.incident = Incident(source_ip="192.0.2.1", alert_name="Test incident", severity="HIGH",
            correlation_risk_score=65, status="NEW", verdict="UNDETERMINED", nodes_involved=["web_node", "network_node"],
            attack_types=["scan"], triggered_rules=["R1"], detection_ids=[self.rows[0].id, self.rows[1].id, 999999],
            multi_stage_attack=False, description="Stored evidence", event_time=self.time - timedelta(days=1),
            alert_time=self.time, last_updated=self.time + timedelta(hours=1))
        db.session.add(self.incident)
        db.session.commit()
        self.ids = [row.id for row in self.rows]
        self.incident_id = self.incident.id

    def get(self, path, params=None, status=200, **kwargs):
        response = self.client.get(BASE + path, query_string=params or {}, **kwargs)
        self.assertEqual(response.status_code, status, response.get_data(as_text=True))
        self.assertIsInstance(response.json, dict)
        if status == 200:
            self.assertIn("data", response.json)
            self.assertIn("generated_at", response.json["meta"])
            self.assertIn("filters", response.json["meta"])
        else:
            self.assertIn("code", response.json["error"])
        return response.json

    def all_routes(self):
        return [("/overview", RANGE), ("/incidents", {}), (f"/incidents/{self.incident_id}", {}),
            (f"/incidents/{self.incident_id}/detections", {}), ("/detections", {}),
            (f"/detections/{self.ids[0]}", {}), ("/nodes", RANGE), ("/analytics/severity", RANGE),
            ("/analytics/trends", RANGE)]

    def test_overview_actual_counts_and_exclusive_end(self):
        body = self.get("/overview", RANGE)["data"]
        self.assertEqual(body["detections"], dict(total=3, prediction_1=1, prediction_0=2,
            with_triggered_rules=2, distinct_source_ips=3))
        self.assertEqual(body["incidents"], dict(total=1, unresolved=1, by_status={"NEW": 1}, by_severity={"HIGH": 1}))

    def test_overview_defaults_to_24_hours_and_empty_is_zero(self):
        body = self.get("/overview")
        bounds = body["meta"]["filters"]
        self.assertEqual(datetime.fromisoformat(bounds["to"]) - datetime.fromisoformat(bounds["from"]), timedelta(hours=24))
        self.assertEqual(body["data"]["detections"]["total"], 0)

    def test_all_nine_routes_are_registered_on_the_actual_backend(self):
        routes = {rule.rule for rule in self.backend.app.url_map.iter_rules()}
        expected = {"/overview", "/incidents", "/incidents/<int:incident_id>",
            "/incidents/<int:incident_id>/detections", "/detections", "/detections/<int:detection_id>",
            "/nodes", "/analytics/severity", "/analytics/trends"}
        self.assertTrue({BASE + suffix for suffix in expected}.issubset(routes))

    def test_empty_database_has_real_zero_counts_and_empty_lists(self):
        db.session.execute(Incident.__table__.delete())
        db.session.execute(Detection.__table__.delete())
        db.session.commit()
        overview = self.get("/overview", RANGE)["data"]
        self.assertEqual(overview["detections"]["total"], 0)
        self.assertEqual(overview["incidents"]["total"], 0)
        for path in ["/incidents", "/detections"]:
            body = self.get(path)
            self.assertEqual(body["data"]["items"], [])
            self.assertEqual(body["meta"]["pagination"]["total_pages"], 0)
        self.assertEqual(self.get("/analytics/severity", RANGE)["data"]["total"], 0)
        self.assertTrue(all(x["detections"]["total"] == 0 for x in self.get("/analytics/trends", RANGE)["data"]["items"]))
        self.assertTrue(all(x["stored_activity"]["detection_count"] == 0 for x in self.get("/nodes", RANGE)["data"]["items"]))

    def test_incident_pagination_sorting_and_current_status_counts(self):
        template = {column.name: getattr(self.incident, column.name) for column in Incident.__table__.c if column.name != "id"}
        db.session.execute(Incident.__table__.insert(), [dict(template, severity="LOW", correlation_risk_score=10,
            status="RESOLVED", alert_time=self.time + timedelta(hours=1)),
            dict(template, severity="LEGACY", correlation_risk_score=90, alert_time=self.time + timedelta(hours=2))])
        db.session.commit()
        first = self.get("/incidents", dict(page_size=1, sort="correlation_risk_score"))
        second = self.get("/incidents", dict(page_size=1, page=2, sort="correlation_risk_score"))
        self.assertEqual(first["data"]["items"][0]["severity"], "LEGACY")
        self.assertEqual(second["data"]["items"][0]["severity"], "HIGH")
        self.assertEqual(first["meta"]["pagination"], dict(page=1, page_size=1, total_items=3, total_pages=3))
        self.assertEqual(self.get("/overview", RANGE)["data"]["incidents"]["unresolved"], 2)
        distribution = self.get("/analytics/severity", RANGE)["data"]
        self.assertEqual(distribution["total"], 3)
        self.assertEqual(distribution["items"][-1], dict(severity="LEGACY", count=1))

    def test_incident_list_filters_search_and_summary(self):
        params = dict(RANGE, severity="HIGH", status="NEW", verdict="UNDETERMINED", node="web_node",
                      source_ip="192.0.2.1", q="INCIDENT", sort="correlation_risk_score", order="asc")
        result = self.get("/incidents", params)
        self.assertEqual([row["id"] for row in result["data"]["items"]], [self.incident_id])
        self.assertNotIn("detection_ids", result["data"]["items"][0])
        self.assertEqual(self.get("/incidents", {"node": "authentication_node"})["data"]["items"], [])
        self.assertEqual(self.get("/incidents", {"q": "%' OR 1=1--"})["data"]["items"], [])

    def test_incident_detail_preserves_evidence_and_unavailable_history(self):
        body = self.get(f"/incidents/{self.incident_id}")["data"]
        self.assertEqual(body["incident"]["description"], "Stored evidence")
        self.assertEqual(body["related_detections"], dict(referenced_count=3, available_count=2, missing_count=1))
        self.assertFalse(body["history"]["available"])
        self.assertEqual(body["history"]["items"], [])
        self.assertEqual(body["incident"]["event_time"], "2025-12-31T12:00:00Z")

    def test_related_detections_use_ids_not_ip_and_support_pagination(self):
        body = self.get(f"/incidents/{self.incident_id}/detections", {"page_size": 1})
        self.assertEqual(body["meta"]["pagination"]["total_items"], 2)
        self.assertEqual(body["data"]["items"][0]["source_ip"], "192.0.2.2")
        params = dict(RANGE, node="authentication_node", prediction=0)
        items = self.get(f"/incidents/{self.incident_id}/detections", params)["data"]["items"]
        self.assertEqual([item["id"] for item in items], self.ids[:1])

    def test_detection_list_pagination_sort_ties_and_out_of_range(self):
        for size in [1, 2, 3, 100]:
            body = self.get("/detections", {"page_size": size})
            self.assertEqual(body["meta"]["pagination"]["total_items"], 4)
            self.assertEqual(len(body["data"]["items"]), min(size, 4))
        body = self.get("/detections", {"page": 2, "page_size": 2, "sort": "id", "order": "asc"})
        self.assertEqual([x["id"] for x in body["data"]["items"]], self.ids[2:])
        self.assertEqual(self.get("/detections", {"page": 10})["data"]["items"], [])
        db.session.execute(text("UPDATE detections SET timestamp=:stamp"), {"stamp": self.time})
        db.session.commit()
        self.assertEqual([x["id"] for x in self.get("/detections")["data"]["items"]], self.ids[::-1])

    def test_detection_filters_legacy_null_and_literal_search(self):
        params = dict(RANGE, node="network_node", prediction=1, risk_min=20, risk_max=30,
                      attack_type="scan", source_ip="192.0.2.2", event_id=self.rows[1].event_id)
        self.assertEqual([x["id"] for x in self.get("/detections", params)["data"]["items"]], [self.ids[1]])
        body = self.get("/detections", {"q": "%_"})["data"]["items"]
        self.assertEqual(len(body), 1)
        self.assertIsNone(body[0]["event_id"])
        self.assertNotIn("canonical_payload", body[0])
        self.assertNotIn("ingestion_result", body[0])

    def test_detection_detail_legacy_and_real_ingestion_snapshot(self):
        body = self.get(f"/detections/{self.ids[0]}")["data"]
        self.assertIsNone(body["detection"]["event_id"])
        self.assertIsNone(body["correlation_at_ingestion"])
        result = self.post(payload(source_ip="198.51.100.10", risk_score=80, prediction=1))
        detail = self.get(f"/detections/{result['detection']['id']}")["data"]
        self.assertEqual(detail["correlation_at_ingestion"], result["correlation"])

    def test_missing_and_invalid_ids_are_json_404(self):
        for path in ["/incidents/999999", "/incidents/999999/detections", "/detections/999999",
                     "/detections/0", "/incidents/999999999999", "/incidents/not-an-id", "/not-a-route"]:
            with self.subTest(path=path):
                self.get(path, status=404)

    def test_severity_distribution_uses_stored_severity_and_alert_time(self):
        body = self.get("/analytics/severity", RANGE)["data"]
        self.assertEqual(body["total"], 1)
        self.assertEqual({x["severity"]: x["count"] for x in body["items"]}, dict(LOW=0, MEDIUM=0, HIGH=1, CRITICAL=0))
        self.assertEqual(body["time_field"], "alert_time")

    def test_trends_hour_day_and_empty_buckets(self):
        body = self.get("/analytics/trends", RANGE)["data"]
        self.assertEqual(len(body["items"]), 3)
        self.assertEqual([x["detections"]["total"] for x in body["items"]], [1, 1, 1])
        self.assertEqual(body["items"][0]["incidents_by_current_severity"], {"HIGH": 1})
        self.assertEqual(body["items"][1]["incidents_created"], 0)
        day = self.get("/analytics/trends", dict(RANGE, interval="day"))["data"]["items"]
        self.assertEqual(len(day), 1)
        self.assertEqual(day[0]["detections"]["total"], 3)
        empty = self.get("/analytics/trends", {"from": "2020-01-01T12:00:00Z", "to": "2020-01-01T13:00:00Z"})["data"]["items"]
        self.assertEqual(empty[0]["detections"], dict(total=0, by_node={}))

    def test_nodes_actual_stored_activity_without_invented_telemetry(self):
        items = self.get("/nodes", RANGE)["data"]["items"]
        self.assertEqual([x["stored_activity"]["detection_count"] for x in items], [1, 1, 1])
        self.assertTrue(all(x["health"]["status"] == "not_configured" for x in items))
        self.assertTrue(all(x["telemetry_available"] is False for x in items))

    def test_invalid_parameters_and_sort_injection_are_400(self):
        cases = [("/detections", {key: value}) for key, value in [
            ("page", "-1"), ("page", "1.5"), ("page_size", "101"), ("prediction", "2"),
            ("risk_min", "nan"), ("risk_max", "101"), ("event_id", "bad"), ("source_ip", "bad"),
            ("from", "2026-01-01"), ("sort", "id; DROP TABLE detections"), ("order", "random"),
            ("q", "x" * 201), ("url", "http://example.com")]]
        cases += [("/detections", {"risk_min": 90, "risk_max": 10}), ("/incidents", {"page_size": 0}),
            ("/analytics/trends", {"interval": "minute"}),
            ("/analytics/trends", {"from": "2020-01-01T00:00:00Z", "to": "2026-01-01T00:00:00Z"}),
            ("/overview", {"from": RANGE["to"], "to": RANGE["from"]}),
            ("/overview", {"to": "0001-01-01T00:00:00Z"}), ("/nodes", {"probe_url": "http://example.com"})]
        for path, params in cases:
            with self.subTest(path=path, params=params):
                self.get(path, params, 400)
        self.get("/detections", [("page", "1"), ("page", "2")], 400)

    def test_database_failure_every_endpoint_and_recovery(self):
        for path, params in self.all_routes():
            with self.subTest(path=path), patch.object(db.engine, "connect", side_effect=OperationalError("secret", {}, Exception("secret"))):
                body = self.get(path, params, 503)
                self.assertNotIn("secret", str(body))
        self.get("/detections")

    def test_schema_not_ready_is_503_and_unexpected_errors_are_sanitized(self):
        with patch("backend.dashboard.schema_issues", return_value=[{"issue": "missing_column"}]):
            self.assertEqual(self.get("/overview", status=503)["error"]["code"], "SCHEMA_NOT_READY")
        with patch("backend.dashboard.schema_issues", side_effect=RuntimeError("secret")):
            body = self.get("/overview", status=500)
            self.assertNotIn("secret", str(body))

    def test_read_only_transaction_is_enforced_for_every_endpoint(self):
        before = self.fingerprint()
        def verify(connection):
            self.assertEqual(connection.scalar(text("SHOW transaction_read_only")), "on")
            self.assertEqual(connection.scalar(text("SHOW transaction_isolation")), "repeatable read")
            self.assertEqual(connection.scalar(text("SHOW statement_timeout")), "3s")
            return []
        with patch("backend.dashboard.schema_issues", side_effect=verify), patch.object(db.session, "commit") as commit:
            for path, params in self.all_routes():
                self.get(path, params)
            commit.assert_not_called()
        self.assertEqual(before, self.fingerprint())
        # A deliberately attempted write at the read-only boundary is rejected
        # by PostgreSQL itself, not merely omitted by the Python handlers.
        def try_write(connection):
            connection.execute(text("DELETE FROM detections"))
            return []
        with patch("backend.dashboard.schema_issues", side_effect=try_write):
            self.get("/overview", status=503)
        self.assertEqual(before, self.fingerprint())

    def fingerprint(self):
        with db.engine.connect() as conn:
            return (conn.execute(text("SELECT md5(string_agg(row_to_json(d)::text, ',' ORDER BY id)) FROM detections d")).scalar(),
                    conn.execute(text("SELECT md5(string_agg(row_to_json(i)::text, ',' ORDER BY id)) FROM incidents i")).scalar(),
                    conn.execute(text("SELECT last_value,is_called FROM detections_id_seq")).one(),
                    conn.execute(text("SELECT last_value,is_called FROM incidents_id_seq")).one())

    def test_methods_local_access_host_and_proxy_headers(self):
        for path, params in self.all_routes():
            with self.subTest(path=path):
                for method in ["POST", "PUT", "PATCH", "DELETE"]:
                    response = self.client.open(BASE + path, method=method)
                    self.assertEqual(response.status_code, 405)
                    self.assertEqual(response.json["error"]["code"], "METHOD_NOT_ALLOWED")
        self.get("/overview", status=403, environ_overrides={"REMOTE_ADDR": "192.0.2.1"})
        self.get("/overview", status=403, headers={"Host": "attacker.example"})
        self.get("/overview", status=403, environ_overrides={"REMOTE_ADDR": "192.0.2.1"}, headers={"X-Forwarded-For": "127.0.0.1"})

    def test_cors_is_explicit_local_and_never_wildcard(self):
        response = self.client.get(BASE + "/detections", headers={"Origin": "http://localhost:5173"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "http://localhost:5173")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        for origin in ["http://evil.example", "null", "http://localhost:9999"]:
            response = self.client.get(BASE + "/detections", headers={"Origin": origin})
            self.assertEqual(response.status_code, 403)
            self.assertNotIn("Access-Control-Allow-Origin", response.headers)
        self.app.config["DASHBOARD_FRONTEND_ORIGINS"] = ("http://evil.example", "*")
        self.get("/detections", status=403, headers={"Origin": "http://evil.example"})

    def test_node_probe_success_timeout_redirect_invalid_body_and_no_client_urls(self):
        from backend.dashboard import probe
        import requests
        self.app.config.update(DASHBOARD_NODE_URLS={"web_node": "http://127.0.0.1:5003/health"}, DASHBOARD_PROBE_TIMEOUT=.2)
        with patch("backend.dashboard.requests.Session") as factory:
            session = factory.return_value.__enter__.return_value
            response = session.get.return_value.__enter__.return_value
            response.status_code = 200
            response.iter_content.return_value = [b'{"status":"running","service":"web_node"}']
            self.assertEqual(probe("web_node")["status"], "healthy")
            session.get.assert_called_with("http://127.0.0.1:5003/health", timeout=(.2, .2), allow_redirects=False, stream=True)
            self.assertFalse(session.trust_env)
            items = self.get("/nodes", RANGE)["data"]["items"]
            self.assertEqual(items[-1]["health"]["status"], "healthy")
            response.status_code = 302
            self.assertEqual(probe("web_node")["status"], "invalid_response")
            response.status_code = 200
            response.iter_content.return_value = [b"not json"]
            self.assertEqual(probe("web_node")["status"], "invalid_response")
            response.iter_content.return_value = [b"x" * 8193]
            self.assertEqual(probe("web_node")["status"], "invalid_response")
            session.get.side_effect = requests.Timeout()
            self.assertEqual(probe("web_node")["status"], "unreachable")
        self.app.config["DASHBOARD_NODE_URLS"] = {"web_node": "http://example.com/health"}
        with patch("backend.dashboard.requests.Session") as factory:
            self.assertEqual(probe("web_node")["status"], "not_configured")
            factory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
