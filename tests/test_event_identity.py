"""Node metadata propagation and retry UUID retention, with no real HTTP."""

import contextlib
import importlib
import io
import unittest
from uuid import UUID, uuid4
from unittest.mock import patch

import requests

from backend.nodes.event_identity import ensure_event_id, new_event_id


class NodeIdentityTests(unittest.TestCase):
    def test_new_observations_get_distinct_ids_even_if_identical(self):
        self.assertNotEqual(new_event_id({}), new_event_id({}))

    def test_retrying_same_detection_object_preserves_id(self):
        detection = {}
        first = ensure_event_id(detection)
        self.assertEqual(ensure_event_id(detection), first)
        self.assertEqual(str(UUID(first)), first)

    def test_all_soc_clients_reuse_id_after_timeout(self):
        for name, function in [("auth", "send_detection"), ("network", "send_detection_to_soc"),
                               ("web", "send_detection_to_soc")]:
            with self.subTest(node=name):
                client = importlib.import_module(f"backend.nodes.{name}.soc_client")
                detection = {"node": name}
                with patch.object(client.requests, "post", side_effect=requests.Timeout("controlled")):
                    self.assertFalse(getattr(client, function)(detection)["sent"])
                first = detection["event_id"]
                with patch.object(client.requests, "post") as post:
                    post.return_value.status_code = 201
                    self.assertTrue(getattr(client, function)(detection)["sent"])
                    self.assertEqual(post.call_args.kwargs["json"]["event_id"], first)

    def test_nodes_propagate_supplied_id_and_generate_new_ids(self):
        from test_auth_node import event as auth_event
        from test_network_node import event as network_event
        from test_web_node import event as web_event
        for name, endpoint, build in [("auth", "auth", auth_event), ("network", "network", network_event),
                                       ("web", "web", web_event)]:
            with self.subTest(node=name), contextlib.redirect_stdout(io.StringIO()):
                node = importlib.import_module(f"backend.nodes.{name}.app")
                predict_name = "predict_auth_event" if name == "auth" else f"predict_{name}_features"
                send_name = "send_detection" if name == "auth" else "send_detection_to_soc"
                result = dict(prediction=0, ml_confidence=.1, risk_score=10, risk_level="LOW", action="ALLOW")
                with patch.object(node, predict_name, return_value=result), \
                        patch.object(node, send_name, return_value={"sent": True}), \
                        patch.object(requests.sessions.Session, "request", side_effect=AssertionError("No HTTP")):
                    event_id = str(uuid4())
                    response = node.app.test_client().post(f"/api/{endpoint}-event", json=build(event_id=event_id))
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json["detection"]["event_id"], event_id)
                    responses = [node.app.test_client().post(f"/api/{endpoint}-event", json=build()) for _ in range(2)]
                    self.assertNotEqual(responses[0].json["detection"]["event_id"], responses[1].json["detection"]["event_id"])
                    invalid = node.app.test_client().post(f"/api/{endpoint}-event", json=build(event_id="invalid"))
                    self.assertEqual(invalid.status_code, 400)


if __name__ == "__main__":
    unittest.main()
