import requests


SOC_DETECTIONS_URL = (
    "http://127.0.0.1:5000/api/detections"
)


def send_detection_to_soc(detection):
    """
    Send the standardized Network detection
    to the central SOC backend.
    """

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
            return {
                "sent": True,
                "status_code": (
                    response.status_code
                )
            }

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