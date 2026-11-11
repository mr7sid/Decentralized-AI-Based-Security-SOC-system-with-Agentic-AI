import requests
from backend.nodes.event_identity import ensure_event_id
from backend.nodes.forwarding import central_endpoint, delivery_details


SOC_DETECTIONS_URL = central_endpoint()


def send_detection_to_soc(detection):
    """
    Send the standardized Network detection
    to the central SOC backend.
    """

    ensure_event_id(detection)
    try:
        response = requests.post(
            SOC_DETECTIONS_URL,
            json=detection,
            timeout=5
        )

        if response.status_code in [
            200,
            201
        ]:
            return delivery_details(response, detection)

        return {
            "sent": False,
            "status_code": (
                response.status_code
            ),
            "error": response.text
        }

    except requests.RequestException as error:

        return {
            "sent": False,
            "error": (
                "Central SOC connection failed: "
                f"{error}"
            )
        }
