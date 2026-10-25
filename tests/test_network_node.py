"""Synthetic Network Node regressions; forwarding is mocked, with no database.

Run: .\\venv\\Scripts\\python.exe -B -m unittest discover -s tests -v
"""

import contextlib
import importlib
import io
import math
import unittest
from unittest.mock import patch

import requests

from backend.nodes.network import feature_builder
from backend.nodes.network.rules import evaluate_network_rules
from backend.nodes.network.state_tracker import NetworkStateTracker


def event(**changes):
    return dict({
        "source_ip": "192.0.2.10", "destination_ip": "198.51.100.20",
        "source_port": 50000, "destination_port": 443, "protocol": 6,
        "packet_count": 20, "bytes_transferred": 1600,
        "connection_duration": 1_000_000, "syn_flag_count": 1,
        "rst_flag_count": 0, "ack_flag_count": 19,
        "timestamp": "2026-01-01T03:00:00+00:00",
    }, **changes)


class NetworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with contextlib.redirect_stdout(io.StringIO()):
            cls.node = importlib.import_module("backend.nodes.network.app")
        cls.model = importlib.import_module("backend.nodes.network.model")

    def setUp(self):
        self.addCleanup(patch.stopall)
        self.tracker = NetworkStateTracker()
        patch.object(feature_builder, "network_state_tracker", self.tracker).start()
        self.predict = patch.object(self.node, "predict_network_features", return_value={
            "prediction": 0, "ml_confidence": 0.1, "risk_score": 10.0,
        }).start()
        self.forward = patch.object(self.node, "send_detection_to_soc", return_value={
            "sent": True, "status_code": 201,
        }).start()
        patch.object(requests.sessions.Session, "request", side_effect=AssertionError(
            "Real HTTP requests are forbidden in Network Node tests."
        )).start()
        self.client = self.node.app.test_client()

    def post(self, payload):
        return self.client.post("/api/network-event", json=payload)

    def assert_invalid(self, payload):
        response = self.post(payload)
        self.assertEqual(response.status_code, 400)
        self.assertIsInstance(response.json["error"], str)
        self.predict.assert_not_called()
        self.forward.assert_not_called()
        self.assertEqual(dict(self.tracker.destinations_by_source), {})

    def test_null_packet_count_returns_client_error(self):
        self.assert_invalid(event(packet_count=None))

    def test_non_object_json_returns_client_error(self):
        for value in [1, True, [1], "text"]:
            with self.subTest(value=value):
                self.assert_invalid(value)

    def test_missing_fields(self):
        for field in event():
            payload = event()
            del payload[field]
            with self.subTest(field=field):
                self.assert_invalid(payload)

    def test_empty_null_and_malformed_json(self):
        for body in ["", "{", "null", "[]", "{}"]:
            with self.subTest(body=body):
                response = self.client.post("/api/network-event", data=body,
                                            content_type="application/json")
                self.assertEqual(response.status_code, 400)
                self.assertIsInstance(response.json["error"], str)
        self.predict.assert_not_called()
        self.forward.assert_not_called()

    def test_null_numeric_fields(self):
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "bytes_transferred", "connection_duration", "syn_flag_count",
                      "rst_flag_count", "ack_flag_count"]:
            with self.subTest(field=field):
                self.assert_invalid(event(**{field: None}))

    def test_boolean_numeric_fields(self):
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "bytes_transferred", "connection_duration", "syn_flag_count",
                      "rst_flag_count", "ack_flag_count"]:
            with self.subTest(field=field):
                self.assert_invalid(event(**{field: True}))

    def test_structured_numeric_fields(self):
        for field in ["packet_count", "bytes_transferred", "connection_duration"]:
            for value in [[], {}]:
                with self.subTest(field=field, value=value):
                    self.assert_invalid(event(**{field: value}))

    def test_nonfinite_numbers(self):
        for field in ["packet_count", "bytes_transferred", "connection_duration"]:
            for value in [float("nan"), float("inf"), float("-inf"), "nan", "inf"]:
                with self.subTest(field=field, value=value):
                    self.assert_invalid(event(**{field: value}))

    def test_invalid_integer_strings(self):
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "syn_flag_count", "rst_flag_count", "ack_flag_count"]:
            with self.subTest(field=field):
                self.assert_invalid(event(**{field: "not-a-number"}))

    def test_negative_counts_and_measurements(self):
        for field in ["packet_count", "bytes_transferred", "connection_duration",
                      "syn_flag_count", "rst_flag_count", "ack_flag_count"]:
            with self.subTest(field=field):
                self.assert_invalid(event(**{field: -1}))

    def test_port_and_protocol_ranges(self):
        for field, values in [("source_port", [-1, 65536]),
                              ("destination_port", [-1, 65536]), ("protocol", [-1, 256])]:
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assert_invalid(event(**{field: value}))

    def test_fractional_counts_and_ports_are_not_silently_truncated(self):
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "syn_flag_count", "rst_flag_count", "ack_flag_count"]:
            with self.subTest(field=field):
                self.assert_invalid(event(**{field: 1.5}))

    def test_invalid_endpoint_addresses(self):
        for field in ["source_ip", "destination_ip"]:
            for value in [None, 123, "", "not-an-ip", "999.1.2.3", "192.0.2.1/24"]:
                with self.subTest(field=field, value=value):
                    self.assert_invalid(event(**{field: value}))

    def test_invalid_timestamp(self):
        for value in [None, [], 20260101, "", "invalid", "2026-01-01T25:00:00Z"]:
            with self.subTest(value=value):
                self.assert_invalid(event(timestamp=value))

    def test_invalid_late_field_does_not_add_destination(self):
        self.assert_invalid(event(protocol="invalid"))

    def test_forward_failure_returns_502_with_detection(self):
        self.forward.return_value = {"sent": False, "status_code": 500,
                                     "error": "controlled SOC error"}
        response = self.post(event())
        self.assertEqual(response.status_code, 502)
        self.assertFalse(response.json["soc"]["sent"])
        self.assertEqual(response.json["detection"]["node"], "network_node")
        self.assertEqual(set(response.json), {"features", "detection", "soc"})

    def test_forward_timeout_returns_502(self):
        from backend.nodes.network.soc_client import send_detection_to_soc
        with patch.object(self.node, "send_detection_to_soc", wraps=send_detection_to_soc), \
                patch("backend.nodes.network.soc_client.requests.post",
                      side_effect=requests.Timeout("controlled timeout")):
            response = self.post(event())
        self.assertEqual(response.status_code, 502)
        self.assertFalse(response.json["soc"]["sent"])

    def test_forward_connection_failure_returns_502(self):
        from backend.nodes.network.soc_client import send_detection_to_soc
        with patch.object(self.node, "send_detection_to_soc", wraps=send_detection_to_soc), \
                patch("backend.nodes.network.soc_client.requests.post",
                      side_effect=requests.ConnectionError("controlled outage")):
            response = self.post(event())
        self.assertEqual(response.status_code, 502)

    def test_successful_forwarding_keeps_200_and_payload(self):
        response = self.post(event())
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json["soc"]["sent"])
        self.assertEqual(response.json["detection"]["source_ip"], "192.0.2.10")
        self.forward.assert_called_once_with(response.json["detection"])

    def test_valid_numeric_strings_keep_existing_conversion(self):
        payload = event()
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "bytes_transferred", "connection_duration", "syn_flag_count",
                      "rst_flag_count", "ack_flag_count"]:
            payload[field] = str(payload[field])
        response = self.post(payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["features"]["Packet count"], 20)
        self.assertEqual(response.json["features"]["Flow Packets/s"], 20)

    def test_integer_valued_floats_keep_existing_conversion(self):
        payload = event()
        for field in ["source_port", "destination_port", "protocol", "packet_count",
                      "syn_flag_count", "rst_flag_count", "ack_flag_count"]:
            payload[field] = float(payload[field])
        response = self.post(payload)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["features"]["Packet count"], 20)

    def test_port_and_protocol_boundaries_are_valid(self):
        for port, protocol in [(0, 0), (65535, 255)]:
            with self.subTest(port=port, protocol=protocol):
                response = self.post(event(source_port=port, destination_port=port,
                                           protocol=protocol))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["features"]["Protocol"], protocol)

    def test_valid_ipv6_and_timestamp_formats_preserve_metadata(self):
        for timestamp in ["2026-01-01T03:00:00Z", "2026-01-01T08:00:00+05:00",
                          "2026-01-01T03:00:00"]:
            with self.subTest(timestamp=timestamp):
                response = self.post(event(source_ip="2001:0db8::10",
                                           destination_ip="2001:db8::20", timestamp=timestamp))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["detection"]["source_ip"], "2001:0db8::10")
                self.assertEqual(response.json["detection"]["timestamp"], timestamp)
                self.assertEqual(response.json["features"]["Hour-Spend"], int(timestamp[11:13]))

    def test_saved_feature_order_and_calculations(self):
        features = feature_builder.build_network_features(event())
        self.assertEqual(list(features), self.model.NETWORK_FEATURES)
        self.assertEqual(list(features), list(self.model.network_model.feature_names_in_))
        self.assertEqual(list(features.values()), [1, 0, 0, 6, 20, 1600.0, 1_000_000.0,
                                                  1, 1, 0, 3, 20.0, 19, 80.0, .05, 0.0])

    def test_short_duration_floor_and_zero_packet_behavior_unchanged(self):
        short = self.post(event(connection_duration=1000))
        self.assertEqual(short.status_code, 200)
        self.assertEqual(short.json["features"]["Connection duration"], 1000)
        self.assertEqual(short.json["features"]["Flow Packets/s"], 2000)
        zero = self.post(event(packet_count=0, bytes_transferred=0, connection_duration=0,
                               syn_flag_count=0, ack_flag_count=0))
        self.assertEqual(zero.status_code, 200)
        self.assertEqual(zero.json["features"]["Packet count"], 1)
        self.assertEqual(zero.json["features"]["Flow Packets/s"], 100)

    def test_destination_history_remains_cumulative_and_unique(self):
        self.assertEqual(self.post(event()).json["features"]["Number of destinations"], 1)
        self.assertEqual(self.post(event()).json["features"]["Number of destinations"], 1)
        response = self.post(event(destination_ip="198.51.100.21", timestamp="2026-02-01T03:00:00Z"))
        self.assertEqual(response.json["features"]["Number of destinations"], 2)
        self.assertEqual(self.post(event(source_ip="192.0.2.11")).json["features"]["Number of destinations"], 1)

    def test_micro_flow_fastpath_thresholds_unchanged(self):
        for port in [53, 80, 443, 5228]:
            with self.subTest(port=port):
                response = self.post(event(destination_port=port, packet_count=10,
                                           syn_flag_count=2, rst_flag_count=1, ack_flag_count=7))
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json["detection"]["risk_score"], .001)
        self.predict.assert_not_called()

    def test_non_micro_flow_uses_model(self):
        for changes in [dict(packet_count=11), dict(syn_flag_count=3),
                        dict(rst_flag_count=2), dict(destination_port=22)]:
            self.predict.reset_mock()
            with self.subTest(changes=changes):
                response = self.post(dict(event(packet_count=10), **changes))
                self.assertEqual(response.status_code, 200)
                self.predict.assert_called_once()

    def test_rule_risk_override_and_confidence_unchanged(self):
        response = self.post(event(packet_count=20, syn_flag_count=10, ack_flag_count=10))
        detection = response.json["detection"]
        self.assertEqual(detection["triggered_rules"], ["N3_SYN_FLOOD"])
        self.assertEqual(detection["risk_score"], 82.464)
        self.assertEqual(detection["prediction"], 1)
        self.assertEqual(detection["ml_confidence"], .1)

    def test_rule_threshold_boundaries_unchanged(self):
        features = feature_builder.build_network_features(event())
        cases = [({"SYN flag count": 10, "SYN_Ratio": .4}, []),
                 ({"SYN flag count": 10, "SYN_Ratio": .41}, ["N3_SYN_FLOOD"]),
                 ({"RST flag count": 5, "RST_Ratio": .3}, []),
                 ({"RST flag count": 5, "RST_Ratio": .31}, ["N3_RST_BURST"]),
                 ({"Number of destinations": 30}, []),
                 ({"Number of destinations": 31}, ["N3_PORT_SCAN_SUSPECTED"]),
                 ({"Number of destinations": 31, "Connection duration": 10_000_000}, [])]
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.assertEqual(evaluate_network_rules(dict(features, **changes)), expected)

    def test_real_model_matches_direct_prediction(self):
        with contextlib.redirect_stdout(io.StringIO()), patch.object(
            self.node, "predict_network_features", wraps=self.model.predict_network_features
        ):
            response = self.post(event())
            direct = self.model.predict_network_features(response.json["features"])
        self.assertEqual(response.status_code, 200)
        self.assertTrue(math.isfinite(direct["risk_score"]))
        self.assertTrue(0 <= direct["risk_score"] <= 100)
        for name, value in direct.items():
            self.assertEqual(response.json["detection"][name], value)

    def test_internal_model_failure_remains_500(self):
        self.predict.side_effect = RuntimeError("controlled model failure")
        response = self.post(event())
        self.assertEqual(response.status_code, 500)
        self.assertIsInstance(response.json["error"], str)
        self.forward.assert_not_called()

    def test_soc_client_status_codes_and_timeout_setting(self):
        from backend.nodes.network.soc_client import send_detection_to_soc
        for status in [200, 201, 400, 500]:
            with self.subTest(status=status), patch("backend.nodes.network.soc_client.requests.post") as post:
                post.return_value.status_code = status
                post.return_value.text = "controlled response"
                self.assertEqual(send_detection_to_soc({"test": True})["sent"], status in [200, 201])
                self.assertEqual(post.call_args.kwargs["timeout"], 5)

    def test_health(self):
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["service"], "network_node")


if __name__ == "__main__":
    unittest.main()
