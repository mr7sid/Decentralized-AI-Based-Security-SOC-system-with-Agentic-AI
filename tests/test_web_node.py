"""Web regressions with synthetic events and mocked HTTP; no database access."""

import contextlib
import importlib
import io
import math
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import requests

from backend.nodes.web import feature_builder
from backend.nodes.web.rules import evaluate_web_rules
from backend.nodes.web.state_tracker import WebStateTracker


T = datetime(2026, 1, 1, tzinfo=timezone.utc)


def event(**changes):
    return dict({
        "source_ip": "192.0.2.10", "method": "GET", "path": "/home",
        "status_code": 200, "bytes": 1000, "timestamp": T.isoformat(),
    }, **changes)


class WebWindowTests(unittest.TestCase):
    def setUp(self):
        self.tracker = WebStateTracker()

    def add(self, second, status=200, ip="192.0.2.10"):
        return self.tracker.update(ip, status, (T + timedelta(seconds=second)).isoformat())

    def test_out_of_order_expiry_checks_all_events(self):
        for second in [0, 60, 10]:
            self.add(second)
        self.assertEqual(self.add(61), {"Request_Count": 2, "Failed_Requests": 0})

    def test_expired_failure_behind_newer_event_is_removed(self):
        self.add(60)
        self.add(10, 404)
        self.assertEqual(self.add(61), {"Request_Count": 2, "Failed_Requests": 0})

    def test_delayed_event_does_not_count_later_timestamps(self):
        self.add(0, 404)
        self.add(20, 500)
        self.assertEqual(self.add(10), {"Request_Count": 2, "Failed_Requests": 1})
        self.assertEqual(self.add(21), {"Request_Count": 4, "Failed_Requests": 2})

    def test_exact_30_second_boundary_is_included(self):
        self.add(0, 404)
        self.assertEqual(self.add(30), {"Request_Count": 2, "Failed_Requests": 1})
        self.assertEqual(self.add(31), {"Request_Count": 2, "Failed_Requests": 0})

    def test_ordered_expiry_and_failure_counts(self):
        self.add(0, 404)
        self.add(1, 500)
        self.assertEqual(self.add(31), {"Request_Count": 2, "Failed_Requests": 1})
        self.assertEqual(self.add(32), {"Request_Count": 2, "Failed_Requests": 0})

    def test_identical_events_each_count(self):
        self.add(0, 404)
        self.assertEqual(self.add(0, 404), {"Request_Count": 2, "Failed_Requests": 2})

    def test_source_ips_are_independent(self):
        self.add(0, 500)
        self.assertEqual(self.add(0, ip="192.0.2.11"), {"Request_Count": 1, "Failed_Requests": 0})

    def test_equivalent_timezones_share_window(self):
        self.tracker.update("192.0.2.10", 404, "2026-01-01T05:00:00+05:00")
        self.assertEqual(self.add(30), {"Request_Count": 2, "Failed_Requests": 1})

    def test_custom_window_parameter_is_preserved(self):
        self.tracker = WebStateTracker(window_seconds=10)
        self.add(0, 404)
        self.assertEqual(self.add(11), {"Request_Count": 1, "Failed_Requests": 0})

    def test_concurrent_requests_are_not_lost_during_expiry(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: self.add(0, 404), range(24)))
        self.assertEqual(sorted(result["Request_Count"] for result in results), list(range(1, 25)))
        self.assertEqual(sorted(result["Failed_Requests"] for result in results), list(range(1, 25)))

    def test_delayed_event_cannot_reconstruct_previously_expired_history(self):
        self.add(0, 404)
        self.add(60)
        self.assertEqual(self.add(10), {"Request_Count": 1, "Failed_Requests": 0})


class WebTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.node = importlib.import_module("backend.nodes.web.app")
        cls.model = importlib.import_module("backend.nodes.web.model")

    def setUp(self):
        self.addCleanup(patch.stopall)
        self.tracker = WebStateTracker()
        patch.object(feature_builder, "web_state_tracker", self.tracker).start()
        self.predict = patch.object(self.node, "predict_web_features", return_value={
            "prediction": 0, "ml_confidence": .1, "risk_score": 10.0, "threshold": .4,
        }).start()
        self.forward = patch.object(self.node, "send_detection_to_soc", return_value={
            "sent": True, "status_code": 201,
        }).start()
        patch.object(requests.sessions.Session, "request", side_effect=AssertionError(
            "Real HTTP requests are forbidden in Web Node tests."
        )).start()
        self.client = self.node.app.test_client()

    def post(self, payload):
        return self.client.post("/api/web-event", json=payload)

    def assert_invalid(self, payload):
        response = self.post(payload)
        self.assertEqual(response.status_code, 400)
        self.assertIsInstance(response.json["error"], str)
        self.predict.assert_not_called()
        self.forward.assert_not_called()
        self.assertEqual(dict(self.tracker.events), {})

    def test_null_status_returns_json_400(self):
        self.assert_invalid(event(status_code=None))

    def test_non_object_requests_return_json_400(self):
        for value in [1, True, [1], "text"]:
            with self.subTest(value=value):
                self.assert_invalid(value)

    def test_empty_null_and_malformed_json(self):
        for body in ["", "{", "null", "[]", "{}"]:
            with self.subTest(body=body):
                response = self.client.post("/api/web-event", data=body,
                                            content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertIsInstance(response.json["error"], str)
        self.predict.assert_not_called()
        self.forward.assert_not_called()

    def test_missing_fields_keep_details(self):
        for name in event():
            payload = event()
            del payload[name]
            with self.subTest(name=name):
                response = self.post(payload)
                self.assertEqual(response.status_code, 400)
                self.assertIn(name, response.json["missing_fields"])

    def test_invalid_numeric_types(self):
        for name in ["status_code", "bytes"]:
            for value in [None, [], {}, True, "bad", 1.5]:
                with self.subTest(name=name, value=value):
                    self.assert_invalid(event(**{name: value}))

    def test_nonfinite_numeric_values(self):
        for name in ["status_code", "bytes"]:
            for value in [float("nan"), float("inf"), float("-inf"), "nan", "inf"]:
                with self.subTest(name=name, value=value):
                    self.assert_invalid(event(**{name: value}))

    def test_numeric_ranges(self):
        for changes in [dict(status_code=99), dict(status_code=600), dict(bytes=-1)]:
            with self.subTest(changes=changes):
                self.assert_invalid(event(**changes))

    def test_invalid_source_ip(self):
        for value in [None, 123, "", "not-an-ip", "999.1.2.3", "192.0.2.1/24"]:
            with self.subTest(value=value):
                self.assert_invalid(event(source_ip=value))

    def test_invalid_method_and_path_types(self):
        for name in ["method", "path"]:
            for value in [None, [], {}, 123, "", "   "]:
                with self.subTest(name=name, value=value):
                    self.assert_invalid(event(**{name: value}))

    def test_invalid_timestamp(self):
        for value in [None, [], 20260101, "", "invalid", "2026-01-01T25:00:00Z"]:
            with self.subTest(value=value):
                self.assert_invalid(event(timestamp=value))

    def test_soc_failure_returns_502_preserving_details(self):
        details = {"sent": False, "status_code": 503, "error": "controlled SOC unavailable"}
        self.forward.return_value = details
        response = self.post(event())
        self.assertEqual(response.status_code, 502)
        self.assertEqual(response.json["soc"], details)
        self.assertEqual(set(response.json), {"features", "detection", "soc"})

    def test_timeout_returns_502(self):
        from backend.nodes.web.soc_client import send_detection_to_soc
        with patch.object(self.node, "send_detection_to_soc", wraps=send_detection_to_soc), \
                patch("backend.nodes.web.soc_client.requests.post", side_effect=requests.Timeout("controlled timeout")):
            response = self.post(event())
        self.assertEqual(response.status_code, 502)
        self.assertIn("controlled timeout", response.json["soc"]["error"])

    def test_connection_failure_returns_502(self):
        from backend.nodes.web.soc_client import send_detection_to_soc
        with patch.object(self.node, "send_detection_to_soc", wraps=send_detection_to_soc), \
                patch("backend.nodes.web.soc_client.requests.post", side_effect=requests.ConnectionError("controlled outage")):
            response = self.post(event())
        self.assertEqual(response.status_code, 502)
        self.assertIn("controlled outage", response.json["soc"]["error"])

    def test_successful_forwarding_keeps_response_contract(self):
        response = self.post(event())
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["detection"]["attack_type"], "benign_web_traffic")
        self.assertEqual(response.json["detection"]["triggered_rules"], [])
        self.forward.assert_called_once_with(response.json["detection"])

    def test_feature_names_order_and_calculations(self):
        features = feature_builder.build_web_features(event())
        self.assertEqual(list(features), self.model.WEB_FEATURES)
        self.assertEqual(list(features), list(self.model.web_model.feature_names_in_))
        self.assertEqual(list(features.values()), [math.log1p(1000), math.log1p(1), 0,
                                                  5, 1, 0, 0, "GET", 200])

    def test_out_of_order_api_features_exclude_expired_failure(self):
        for seconds, status in [(60, 200), (10, 404)]:
            self.post(event(timestamp=(T + timedelta(seconds=seconds)).isoformat(), status_code=status))
        response = self.post(event(timestamp=(T + timedelta(seconds=61)).isoformat()))
        self.assertEqual(response.json["features"]["log_req_count"], math.log1p(2))
        self.assertEqual(response.json["features"]["failure_ratio"], 0)

    def test_numeric_strings_integer_floats_and_zero_bytes(self):
        for status, size in [("200", "1000"), (200.0, 1000.0), (200, 0)]:
            with self.subTest(status=status, size=size):
                response = self.post(event(status_code=status, bytes=size))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["features"]["Status_Code"], 200)
                self.assertEqual(response.json["features"]["log_bytes"], math.log1p(int(size)))

    def test_valid_metadata_and_unknown_methods_are_preserved(self):
        for timestamp in ["2026-01-01T00:00:00Z", "2026-01-01T05:00:00+05:00", "2026-01-01T00:00:00"]:
            with self.subTest(timestamp=timestamp):
                response = self.post(event(source_ip="2001:0db8::10", method="propfind", timestamp=timestamp))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["detection"]["source_ip"], "2001:0db8::10")
                self.assertEqual(response.json["detection"]["timestamp"], timestamp)
                self.assertEqual(response.json["features"]["HTTP_Method"], "PROPFIND")

    def test_double_decoding_and_existing_pattern_rules(self):
        cases = [("/%253Cscript%253E", "has_sqli", "W1_SQLI_OR_XSS_PATTERN"),
                 ("/%252e%252e%252fetc/passwd", "has_path_traversal", "W2_PATH_TRAVERSAL_PATTERN")]
        for path, flag, rule in cases:
            with self.subTest(path=path):
                response = self.post(event(path=path))
                self.assertEqual(response.json["features"][flag], 1)
                self.assertIn(rule, response.json["detection"]["triggered_rules"])

    def test_single_404_does_not_trigger_repetition_rule(self):
        response = self.post(event(status_code=404))
        self.assertNotIn("W3_HIGH_FAILURE_RATIO", response.json["detection"]["triggered_rules"])

    def test_five_failed_requests_trigger_existing_rule(self):
        for _ in range(5):
            response = self.post(event(status_code=404))
        self.assertIn("W3_HIGH_FAILURE_RATIO", response.json["detection"]["triggered_rules"])
        self.assertEqual(response.json["features"]["failure_ratio"], 5 / (5 + 1e-5))

    def test_rule_boundaries_unchanged(self):
        features = feature_builder.build_web_features(event())
        cases = [({"failure_ratio": .5, "log_req_count": 1.79, "Status_Code": 400}, 39, ["W3_HIGH_FAILURE_RATIO"]),
                 ({"failure_ratio": .5, "log_req_count": 1.789, "Status_Code": 400}, 39, []),
                 ({"HTTP_Method": "PATCH", "Status_Code": 400}, 39, ["W4_ABNORMAL_HTTP_METHOD"]),
                 ({"has_sqli": 1}, 40, ["W1_SQLI_OR_XSS_PATTERN", "W5_ML_CORROBORATED"]),
                 ({}, 90, [])]
        for changes, risk, expected in cases:
            with self.subTest(changes=changes, risk=risk):
                self.assertEqual(evaluate_web_rules(dict(features, **changes), risk), expected)

    def test_attack_type_thresholds_unchanged(self):
        for risk, prediction, label in [(39, 0, "benign_web_traffic"), (40, 1, "suspicious_web_traffic"),
                                         (55, 1, "medium_severity_web_attack"), (70, 1, "high_severity_web_attack")]:
            self.predict.return_value = dict(prediction=prediction, ml_confidence=risk / 100, risk_score=risk)
            with self.subTest(risk=risk):
                self.assertEqual(self.post(event()).json["detection"]["attack_type"], label)

    def test_model_threshold_and_clipping_unchanged(self):
        features = feature_builder.build_web_features(event())
        threshold = self.model.WEB_THRESHOLD
        for score in [threshold - .0001, threshold, -1, 2]:
            with self.subTest(score=score), patch.object(self.model.web_model, "predict", return_value=[score]):
                output = self.model.predict_web_features(features)
                clipped = min(max(score, 0), 1)
                self.assertEqual(output["prediction"], int(clipped >= threshold))
                self.assertEqual(output["risk_score"], round(clipped * 100, 4))

    def test_real_model_and_categorical_preprocessing_match_direct_prediction(self):
        encoder = self.model.web_model.named_steps["preprocessor"].named_transformers_["cat"]
        self.assertEqual(encoder.handle_unknown, "ignore")
        for method in ["GET", "PROPFIND"]:
            with self.subTest(method=method), contextlib.redirect_stdout(io.StringIO()), patch.object(
                self.node, "predict_web_features", wraps=self.model.predict_web_features
            ):
                response = self.post(event(method=method))
                direct = self.model.predict_web_features(response.json["features"])
                self.assertEqual(response.status_code, 200)
                self.assertTrue(math.isfinite(direct["risk_score"]))
                self.assertTrue(0 <= direct["risk_score"] <= 100)
                for name in ["prediction", "ml_confidence", "risk_score"]:
                    self.assertEqual(response.json["detection"][name], direct[name])

    def test_internal_model_failure_remains_json_500(self):
        self.predict.side_effect = RuntimeError("controlled model failure")
        response = self.post(event())
        self.assertEqual(response.status_code, 500)
        self.assertIsInstance(response.json["error"], str)
        self.forward.assert_not_called()

    def test_soc_client_success_and_error_details(self):
        from backend.nodes.web.soc_client import send_detection_to_soc
        for status in [200, 201, 400, 503]:
            with self.subTest(status=status), patch("backend.nodes.web.soc_client.requests.post") as post:
                post.return_value.status_code = status
                post.return_value.text = "controlled response body"
                output = send_detection_to_soc({"test": True})
                self.assertEqual(output["sent"], status in [200, 201])
                self.assertEqual(output["status_code"], status)
                if status not in [200, 201]:
                    self.assertEqual(output["error"], "controlled response body")
                self.assertEqual(post.call_args.kwargs["timeout"], 5)

    def test_health(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["service"], "web_node")


if __name__ == "__main__":
    unittest.main()
