"""Authentication regressions. Run: venv/Scripts/python.exe -B -m unittest discover -s tests -v.

All events are synthetic. HTTP forwarding is mocked; no central app or database
is imported. The saved authentication model is only read, never updated.
"""

import contextlib
import importlib
import io
import math
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

import requests

from backend.nodes.auth.feature_builder import FEATURE_NAMES, build_features
from backend.nodes.auth.rules import evaluate_auth_rules
from backend.nodes.auth.state_tracker import AuthStateTracker


def event(**changes):
    return dict({
        "username": "alice",
        "source_ip": "192.0.2.10",
        "login_successful": False,
        "timestamp": "2026-01-01T03:00:00+00:00",
        "user_agent": "Mozilla/5.0 desktop",
    }, **changes)


class AuthenticationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.node = importlib.import_module("backend.nodes.auth.app")
        cls.model = importlib.import_module("backend.nodes.auth.model")

    def setUp(self):
        self.addCleanup(patch.stopall)
        patch.object(self.node, "state_tracker", AuthStateTracker()).start()
        self.predict = patch.object(self.node, "predict_auth_event", return_value={
            "prediction": 0, "ml_confidence": 0.1, "risk_score": 10.0,
            "risk_level": "LOW", "action": "ALLOW",
        }).start()
        self.forward = patch.object(
            self.node, "send_detection", return_value={"sent": True, "status_code": 201}
        ).start()
        patch.object(requests.sessions.Session, "request", side_effect=AssertionError(
            "Real HTTP requests are forbidden in authentication tests."
        )).start()
        self.client = self.node.app.test_client()

    def post(self, payload=None):
        return self.client.post("/api/auth-event", json=event() if payload is None else payload)

    def assert_client_error(self, response):
        self.assertEqual(response.status_code, 400)
        self.assertIsInstance(response.json["error"], str)
        self.predict.assert_not_called()
        self.forward.assert_not_called()

    def test_prediction_failure_then_retry_counts_once(self):
        self.predict.side_effect = RuntimeError("controlled inference failure")
        self.assertEqual(self.post().status_code, 500)
        self.forward.assert_not_called()
        self.predict.side_effect = None
        response = self.post()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["features"]["Failed-login-count"], 1)

    def test_prediction_value_error_then_retry_counts_once(self):
        self.predict.side_effect = ValueError("controlled model input failure")
        self.assertEqual(self.post().status_code, 422)
        self.predict.side_effect = None
        self.assertEqual(self.post().json["features"]["Failed-login-count"], 1)

    def test_feature_failure_does_not_keep_username_or_count(self):
        with patch.object(self.node, "build_features", side_effect=ValueError("controlled failure")):
            self.assertEqual(self.post(event(username="failed-user")).status_code, 422)
        response = self.post()
        self.assertEqual(response.json["features"]["Failed-login-count"], 1)
        self.assertEqual(response.json["features"]["Number-of-users-targeted"], 1)

    def test_rule_failure_does_not_count_success(self):
        with patch.object(self.node, "evaluate_auth_rules", side_effect=RuntimeError("controlled failure")):
            self.assertEqual(self.post(event(login_successful=True)).status_code, 500)
        response = self.post(event(login_successful=True))
        self.assertEqual(response.json["features"]["Successful-login-count"], 1)

    def test_bad_model_result_does_not_commit_state(self):
        complete_result = self.predict.return_value
        self.predict.return_value = {"risk_score": 10}
        response = self.post()
        self.assertEqual(response.status_code, 500)
        self.assertTrue(response.is_json)
        self.predict.return_value = complete_result
        self.assertEqual(self.post().json["features"]["Failed-login-count"], 1)

    def test_failed_processing_preserves_preexisting_counts(self):
        self.assertEqual(self.post().status_code, 200)
        self.predict.side_effect = RuntimeError("controlled failure")
        self.assertEqual(self.post(event(username="other")).status_code, 500)
        self.predict.side_effect = None
        features = self.post().json["features"]
        self.assertEqual(features["Failed-login-count"], 2)
        self.assertEqual(features["Number-of-users-targeted"], 1)

    def test_identical_failed_attempts_are_separate_events(self):
        first, second = self.post(), self.post()
        self.assertEqual(first.json["features"]["Failed-login-count"], 1)
        self.assertEqual(second.json["features"]["Failed-login-count"], 2)
        self.assertEqual(self.forward.call_count, 2)

    def test_identical_successful_attempts_are_separate_events(self):
        first = self.post(event(login_successful=True))
        second = self.post(event(login_successful=True))
        self.assertEqual(first.json["features"]["Successful-login-count"], 1)
        self.assertEqual(second.json["features"]["Successful-login-count"], 2)

    def test_failure_then_success_keeps_both_counter_meanings(self):
        for _ in range(3):
            self.assertEqual(self.post().status_code, 200)
        response = self.post(event(login_successful=True))
        self.assertEqual(response.json["features"]["Failed-login-count"], 3)
        self.assertEqual(response.json["features"]["Successful-login-count"], 1)
        self.assertIn("A3_FAILURE_THEN_SUCCESS", response.json["detection"]["triggered_rules"])

    def test_forwarding_failure_preserves_locally_processed_event(self):
        self.forward.return_value = {"sent": False, "error": "controlled outage"}
        self.assertEqual(self.post().status_code, 502)
        self.forward.return_value = {"sent": True}
        self.assertEqual(self.post().json["features"]["Failed-login-count"], 2)

    def test_concurrent_separate_attempts_each_count(self):
        def post_one(_):
            with self.node.app.test_client() as client:
                response = client.post("/api/auth-event", json=event())
                self.assertEqual(response.status_code, 200)
                return response.json["features"]["Failed-login-count"]
        with ThreadPoolExecutor(max_workers=4) as pool:
            counts = list(pool.map(post_one, range(12)))
        self.assertEqual(sorted(counts), list(range(1, 13)))

    def test_concurrent_failed_attempt_does_not_erase_successful_attempts(self):
        result = self.predict.return_value
        self.predict.side_effect = [RuntimeError("controlled failure")] + [result] * 11

        def post_one(_):
            with self.node.app.test_client() as client:
                response = client.post("/api/auth-event", json=event())
                return response.status_code, response.json

        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(post_one, range(12)))
        self.assertEqual(sum(status == 500 for status, _ in responses), 1)
        counts = [body["features"]["Failed-login-count"]
                  for status, body in responses if status == 200]
        self.assertEqual(sorted(counts), list(range(1, 12)))

    def test_non_object_json(self):
        for payload in [[], [1], "text", 1, True]:
            with self.subTest(payload=payload):
                self.assert_client_error(self.post(payload))

    def test_null_or_malformed_json(self):
        for body in ["null", "{", ""]:
            with self.subTest(body=body):
                self.assert_client_error(self.client.post(
                    "/api/auth-event", data=body, content_type="application/json"
                ))

    def test_missing_fields(self):
        for name in event():
            payload = event()
            del payload[name]
            with self.subTest(name=name):
                response = self.post(payload)
                self.assertEqual(response.status_code, 400)
                self.assertIn(name, response.json["missing_fields"])
        self.predict.assert_not_called()

    def test_invalid_text_fields(self):
        for name in ["username", "source_ip", "timestamp", "user_agent"]:
            for value in [None, 42, [], {}, "", "   "]:
                with self.subTest(name=name, value=value):
                    self.assert_client_error(self.post(event(**{name: value})))

    def test_login_result_requires_boolean(self):
        for value in [None, 0, 1, "false", "true", [], {}]:
            with self.subTest(value=value):
                self.assert_client_error(self.post(event(login_successful=value)))

    def test_invalid_timestamp(self):
        for value in ["invalid", "2026-99-01T00:00:00Z", "2026-01-01T25:00:00Z"]:
            with self.subTest(value=value):
                self.assert_client_error(self.post(event(timestamp=value)))

    def test_invalid_ip_is_rejected_before_processing(self):
        for value in ["not-an-ip", "999.1.2.3", "192.0.2.1/24", "192.0.2.1 "]:
            with self.subTest(value=value):
                self.assert_client_error(self.post(event(source_ip=value)))

    def test_ipv4_ipv6_and_timestamp_format_are_preserved(self):
        for ip in ["192.0.2.10", "2001:0db8::10"]:
            for timestamp in ["2026-01-01T03:00:00Z", "2026-01-01T08:00:00+05:00", "2026-01-01T03:00:00"]:
                with self.subTest(ip=ip, timestamp=timestamp):
                    response = self.post(event(source_ip=ip, timestamp=timestamp))
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json["detection"]["source_ip"], ip)
                    self.assertEqual(response.json["detection"]["timestamp"], timestamp)
                    self.assertEqual(response.json["features"]["Login-Hour"], int(timestamp[11:13]))

    def test_source_ip_counters_are_independent(self):
        self.post()
        self.assertEqual(self.post(event(source_ip="192.0.2.11")).json["features"]["Failed-login-count"], 1)

    def test_invalid_request_does_not_change_counts(self):
        self.assert_client_error(self.post(event(login_successful="false")))
        self.assertEqual(self.post().json["features"]["Failed-login-count"], 1)

    def test_existing_counter_api_and_cumulative_behavior(self):
        tracker = AuthStateTracker()
        tracker.record_event("192.0.2.10", "alice", False)
        self.assertEqual(tracker.record_event("192.0.2.10", "bob", True), {
            "failed_login_count": 1, "successful_login_count": 1, "number_of_users_targeted": 2,
        })

    def test_saved_feature_names_order_and_calculations(self):
        self.assertEqual(FEATURE_NAMES, list(self.model.MODEL_FEATURES))
        self.assertEqual(FEATURE_NAMES, list(self.model.AUTH_MODEL.feature_names_in_))
        features = build_features(event(), {
            "failed_login_count": 3, "successful_login_count": 1, "number_of_users_targeted": 2,
        })
        self.assertEqual(list(features), FEATURE_NAMES)
        self.assertEqual(list(features.values()), [2, 0, 3, 3, 1, 2, 3 / 5, math.log1p(3), math.log1p(2)])

    def test_risk_policy_boundaries_unchanged(self):
        for probability, action in [(0, "ALLOW"), (.1999, "ALLOW"), (.2, "CAPTCHA"),
                                    (.4999, "CAPTCHA"), (.5, "MFA"), (.7999, "MFA"),
                                    (.8, "BLOCK"), (1, "BLOCK")]:
            with self.subTest(probability=probability):
                self.assertEqual(self.model.get_risk_policy(probability)["action"], action)

    def test_existing_rule_thresholds_unchanged(self):
        features = build_features(event(login_successful=True), {
            "failed_login_count": 5, "successful_login_count": 0, "number_of_users_targeted": 3,
        })
        self.assertEqual(evaluate_auth_rules(features, 80), [
            "A1_BRUTE_FORCE", "A2_PASSWORD_SPRAY", "A3_FAILURE_THEN_SUCCESS",
            "A4_HIGH_FAILURE_RATIO", "A5_HIGH_ML_RISK",
        ])

    def test_real_model_response_matches_direct_prediction(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(
            self.node, "predict_auth_event", wraps=self.model.predict_auth_event
        ):
            response = self.post()
            direct = self.model.predict_auth_event(response.json["features"])
        self.assertEqual(response.status_code, 200)
        self.assertTrue(math.isfinite(direct["risk_score"]))
        self.assertTrue(0 <= direct["risk_score"] <= 100)
        for name, value in direct.items():
            self.assertEqual(response.json["detection"][name], value)

    def test_health(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["service"], "authentication_node")

    def test_soc_client_success_failure_and_timeout(self):
        from backend.nodes.auth.soc_client import send_detection
        for status in [200, 201, 400, 500]:
            with self.subTest(status=status), patch("backend.nodes.auth.soc_client.requests.post") as post:
                post.return_value.status_code = status
                self.assertEqual(send_detection({"test": True})["sent"], status in [200, 201])
                self.assertEqual(post.call_args.kwargs["timeout"], 5)
        with patch("backend.nodes.auth.soc_client.requests.post", side_effect=requests.Timeout("controlled timeout")):
            self.assertFalse(send_detection({"test": True})["sent"])


if __name__ == "__main__":
    unittest.main()
