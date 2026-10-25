"""Permanent real-HTTP scenarios, enabled only by run_http_integration.py.

Ordinary regression discovery skips these when no guarded integration fixture
exists. No live packet collection, production database or enforcement is used.
"""

import contextlib
from datetime import datetime, timedelta, timezone
import importlib
import io
import json
import math
import os
import unittest
from uuid import uuid4

import psycopg2
import requests


@unittest.skipUnless(os.environ.get("SOC_PHASE7_CONFIG"), "Requires guarded real-HTTP integration runner")
class RealHTTPTests(unittest.TestCase):
    harness = None
    results = []

    @classmethod
    def setUpClass(cls):
        from pathlib import Path
        cls.config = json.loads(Path(os.environ["SOC_PHASE7_CONFIG"]).read_text())
        assert cls.config["database"].startswith("soc_phase7_") and cls.config["database"] != "fyp_soc"
        assert cls.config["db_port"] != 5432
        with contextlib.redirect_stdout(io.StringIO()):
            cls.auth_model = importlib.import_module("backend.nodes.auth.model")
            cls.net_model = importlib.import_module("backend.nodes.network.model")
            cls.web_model = importlib.import_module("backend.nodes.web.model")
            cls.net_app = importlib.import_module("backend.nodes.network.app")

    def setUp(self):
        self.http = requests.Session()
        self.http.trust_env = False
        self.addCleanup(self.http.close)
        self.ip = "2001:db8:" + ":".join(uuid4().hex[i:i + 4] for i in range(0, 24, 4))
        self.time = datetime.now(timezone.utc)

    def url(self, service, path):
        return f"http://127.0.0.1:{self.config['ports'][service]}{path}"

    def post(self, service, path, event, status=200):
        response = self.http.post(self.url(service, path), json=event, timeout=15)
        self.assertEqual(response.status_code, status, response.text[:500])
        self.assertTrue(response.is_redirect is False)
        self.assertIsInstance(response.json(), dict)
        return response.json()

    def query(self, sql, params=()):
        with psycopg2.connect(host="127.0.0.1", port=self.config["db_port"], user="soc_test",
                              dbname=self.config["database"], options="-cdefault_transaction_read_only=on -ctimezone=UTC") as conn:
            with conn.cursor() as cursor:
                cursor.execute(sql, params)
                return cursor.fetchall()

    def ddl(self, sql):
        # Fixtures only, against the fresh guarded integration database.
        with psycopg2.connect(host="127.0.0.1", port=self.config["db_port"], user="soc_test",
                              dbname=self.config["database"]) as conn:
            with conn.cursor() as cursor:
                cursor.execute(sql)

    def network(self, ip=None, stamp=None):
        return dict(source_ip=ip or self.ip, destination_ip="198.51.100.20", source_port=50000,
                    destination_port=443, protocol=6, packet_count=20, bytes_transferred=1600,
                    connection_duration=1_000_000, syn_flag_count=10, rst_flag_count=0,
                    ack_flag_count=10, timestamp=(stamp or self.time).isoformat(), event_id=str(uuid4()))

    def auth(self, number=1, ip=None, stamp=None):
        return dict(source_ip=ip or self.ip, username=f"phase7-user-{number}", login_successful=False,
                    user_agent="Mozilla/5.0 desktop", timestamp=(stamp or self.time).isoformat(), event_id=str(uuid4()))

    def web(self, ip=None, stamp=None):
        return dict(source_ip=ip or self.ip, method="GET", path="/search?q=union%20select%20password%20from%20users",
                    status_code=403, bytes=1024, timestamp=(stamp or self.time).isoformat(), event_id=str(uuid4()))

    def node(self, service, event):
        result = self.post(service, f"/api/{service}-event", event)
        self.assertTrue(result["soc"]["sent"])
        self.assertEqual(result["soc"]["status_code"], 201)
        self.assertEqual(result["detection"]["event_id"], event["event_id"])
        self.assertEqual(result["detection"]["timestamp"], event["timestamp"])
        rows = self.query("SELECT prediction,ml_confidence,risk_score,triggered_rules FROM detections WHERE node=%s AND event_id=%s",
                          (result["detection"]["node"], event["event_id"]))
        self.assertEqual(len(rows), 1)
        for actual, name in zip(rows[0], ["prediction", "ml_confidence", "risk_score", "triggered_rules"]):
            self.assertEqual(actual, result["detection"][name])
        return result

    def test_health_and_database_readiness(self):
        for name in ["central", "auth", "network", "web"]:
            response = self.http.get(self.url(name, "/health"), timeout=10)
            self.assertEqual(response.status_code, 200)
        ready = self.http.get(self.url("central", "/ready"), timeout=10)
        self.assertEqual(ready.status_code, 200, ready.text)
        self.assertEqual(ready.json()["schema"], "ready")
        self.assertEqual(ready.json()["issues"], [])

    def test_three_node_ml_rules_correlation_incident_and_times(self):
        from backend.nodes.auth.rules import evaluate_auth_rules
        from backend.nodes.web.rules import evaluate_web_rules
        net = self.node("network", self.network())
        expected = [1, 0, 0, 6, 20, 1600.0, 1_000_000.0, 1, 10, 0,
                    self.time.hour, 20.0, 10, 80.0, .5, 0.0]
        self.assertEqual([net["features"][name] for name in self.net_model.NETWORK_FEATURES], expected)
        with contextlib.redirect_stdout(io.StringIO()):
            ml = self.net_model.predict_network_features(net["features"])
        rules = self.net_app.evaluate_network_rules(net["features"])
        expected_risk = max(ml["risk_score"], self.net_app.calculate_dynamic_rule_risk(net["features"], rules))
        self.assertEqual(net["detection"]["triggered_rules"], ["N3_SYN_FLOOD"])
        self.assertEqual(net["detection"]["risk_score"], expected_risk)
        self.assertEqual(net["detection"]["ml_confidence"], ml["ml_confidence"])
        for number in range(1, 6):
            auth = self.node("auth", self.auth(number, stamp=self.time + timedelta(seconds=number)))
            features = auth["features"]
            self.assertEqual(set(features), set(self.auth_model.MODEL_FEATURES))
            self.assertEqual(features["Failed-login-count"], number)
            self.assertEqual(features["Number-of-users-targeted"], number)
            self.assertEqual(features["Failure-Ratio"], number / (number + 1))
            self.assertEqual(features["Log-Failed-Count"], math.log1p(number))
            with contextlib.redirect_stdout(io.StringIO()):
                prediction = self.auth_model.predict_auth_event(features)
            for name, value in prediction.items():
                self.assertEqual(auth["detection"][name], value)
            self.assertEqual(auth["detection"]["triggered_rules"], evaluate_auth_rules(features, prediction["risk_score"]))
        for rule in ["A1_BRUTE_FORCE", "A2_PASSWORD_SPRAY", "A4_HIGH_FAILURE_RATIO"]:
            self.assertIn(rule, auth["detection"]["triggered_rules"])
        web = self.node("web", self.web(stamp=self.time + timedelta(seconds=6)))
        features = web["features"]
        decoded = "/search?q=union select password from users"
        self.assertEqual([features[name] for name in self.web_model.WEB_FEATURES],
                         [math.log1p(1024), math.log1p(1), 1 / (1 + 1e-5), len(decoded), 1, 1, 0, "GET", 403])
        prediction = self.web_model.predict_web_features(features)
        for name in ["prediction", "ml_confidence", "risk_score"]:
            self.assertEqual(web["detection"][name], prediction[name])
        self.assertEqual(web["detection"]["triggered_rules"], evaluate_web_rules(features, prediction["risk_score"]))
        cache = self.query("SELECT ingestion_result FROM detections WHERE event_id=%s", (web["detection"]["event_id"],))[0][0]
        correlation = cache["correlation"]
        self.assertEqual(correlation["node_count"], 3)
        self.assertTrue(correlation["multi_stage_attack"])
        self.assertEqual((correlation["correlation_risk_score"], correlation["severity"]), (100, "CRITICAL"))
        records = self.query("SELECT count(*) FROM detections WHERE source_ip=%s", (self.ip,))[0][0]
        incidents = self.query("SELECT severity,status,verdict,event_time,alert_time,last_updated,detection_ids FROM incidents WHERE source_ip=%s", (self.ip,))
        self.assertEqual(records, 7)
        self.assertEqual(len(incidents), 1)
        severity, status, verdict, event_time, alert_time, last_updated, ids = incidents[0]
        self.assertEqual((severity, status, verdict), ("CRITICAL", "NEW", "UNDETERMINED"))
        self.assertEqual(event_time, self.time)
        self.assertLessEqual(alert_time, last_updated)
        self.assertEqual(len(ids), 7)
        self.results.append(dict(scenario="three_node_chain", records=records, incidents=1, severity=severity,
                                 node_risks={"network":net["detection"]["risk_score"],"auth":auth["detection"]["risk_score"],"web":web["detection"]["risk_score"]}))

    def test_uuid_retry_and_conflicting_reuse(self):
        original = self.node("web", self.web())["detection"]
        saved = self.query("SELECT ingestion_result FROM detections WHERE event_id=%s", (original["event_id"],))[0][0]
        repeated = self.post("central", "/api/detections", original, 200)
        self.assertTrue(repeated["duplicate"])
        for name in ["detection", "correlation", "incident"]:
            self.assertEqual(repeated[name], saved[name])
        conflict = dict(original, risk_score=99 if original["risk_score"] != 99 else 98)
        self.post("central", "/api/detections", conflict, 409)
        self.assertEqual(self.query("SELECT count(*) FROM detections WHERE source_ip=%s", (self.ip,))[0][0], 1)

    def test_identical_security_observations_with_different_ids(self):
        from backend.correlation.engine import _risk_weight
        template = self.node("web", self.web())["detection"]
        other_ip = "2001:db8:" + ":".join(uuid4().hex[i:i + 4] for i in range(0, 24, 4))
        body = dict(template, source_ip=other_ip)
        scores = []
        for _ in range(3):
            result = self.post("central", "/api/detections", dict(body, event_id=str(uuid4())), 201)
            scores.append(result["correlation"]["correlation_risk_score"])
        base = _risk_weight(body["risk_score"]) + 15
        self.assertEqual(scores, [base, base, min(base + 15, 100)])
        self.assertEqual(self.query("SELECT count(*) FROM detections WHERE source_ip=%s", (other_ip,))[0][0], 3)

    def test_identical_raw_web_requests_are_separate_events(self):
        data = self.web()
        ids = []
        for count in [1, 2, 3]:
            result = self.node("web", dict(data, event_id=str(uuid4())))
            self.assertEqual(result["features"]["log_req_count"], math.log1p(count))
            ids.append(result["detection"]["event_id"])
        self.assertEqual(len(set(ids)), 3)

    def test_invalid_requests_are_400_and_do_not_persist(self):
        before = self.query("SELECT count(*) FROM detections")[0][0]
        for service, body in [("auth", dict(self.auth(), login_successful="false")),
                              ("network", dict(self.network(), packet_count=None)),
                              ("web", dict(self.web(), status_code=None))]:
            self.post(service, f"/api/{service}-event", body, 400)
        self.post("central", "/api/detections", [], 400)
        self.assertEqual(self.query("SELECT count(*) FROM detections")[0][0], before)

    def test_postgres_incident_failure_rolls_back_http_ingestion(self):
        # A controlled database exception after detection insertion, not a mock
        # prediction or a production-code fault endpoint.
        self.ddl("""CREATE FUNCTION phase7_fail_incident() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'controlled phase7 incident failure'; RETURN NEW; END $$;
            CREATE TRIGGER phase7_fail BEFORE INSERT OR UPDATE ON incidents
            FOR EACH ROW EXECUTE FUNCTION phase7_fail_incident();""")
        try:
            failed = self.post("network", "/api/network-event", self.network(), 502)
            self.assertFalse(failed["soc"]["sent"])
            self.assertEqual(failed["soc"]["status_code"], 500)
            self.assertEqual(self.query("SELECT count(*) FROM detections WHERE source_ip=%s", (self.ip,))[0][0], 0)
            self.assertEqual(self.query("SELECT count(*) FROM incidents WHERE source_ip=%s", (self.ip,))[0][0], 0)
        finally:
            self.ddl("DROP TRIGGER phase7_fail ON incidents; DROP FUNCTION phase7_fail_incident();")
        self.post("central", "/api/detections", failed["detection"], 201)
        self.assertEqual(self.query("SELECT count(*) FROM incidents WHERE source_ip=%s", (self.ip,))[0][0], 1)

    def test_z_forwarding_outage_and_recovery(self):
        self.assertIsNotNone(self.harness)
        self.harness.stop("central")
        try:
            before = self.query("SELECT count(*) FROM detections")[0][0]
            failed = []
            for service, body in [("auth", self.auth()), ("network", self.network()), ("web", self.web())]:
                result = self.post(service, f"/api/{service}-event", body, 502)
                self.assertFalse(result["soc"]["sent"])
                failed.append(result["detection"])
            self.assertEqual(self.query("SELECT count(*) FROM detections")[0][0], before)
        finally:
            self.harness.start("central")
        for detection in failed:
            self.post("central", "/api/detections", detection, 201)
        self.assertEqual(self.query("SELECT count(*) FROM detections")[0][0], before + 3)


if __name__ == "__main__":
    unittest.main()
