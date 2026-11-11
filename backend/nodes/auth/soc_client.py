import requests
from backend.nodes.event_identity import ensure_event_id
from backend.nodes.forwarding import central_endpoint, delivery_details


SOC_DETECTIONS_URL = central_endpoint()


def send_detection(detection):
    ensure_event_id(detection)
    try:
        response = requests.post(SOC_DETECTIONS_URL, json=detection, timeout=5)
    except requests.RequestException as error:
        return {"sent": False, "error": f"Central SOC connection failed: {error}"}

    if response.status_code not in (200, 201):
        return {
            "sent": False,
            "error": f"Central SOC returned HTTP {response.status_code}",
            "status_code": response.status_code,
        }
    return delivery_details(response, detection)
