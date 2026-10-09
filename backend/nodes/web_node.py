from pathlib import Path
from datetime import datetime, timezone
import requests

import joblib
import pandas as pd


# ---------------------------------------------------------
# WEB RULE ENGINE
# ---------------------------------------------------------

def evaluate_web_rules(event_data, risk_score):
    """
    Evaluate Web Node SOC rules.

    Returns a list of triggered rule names.
    """

    triggered_rules = []

    request_count = event_data["Request_Count"]
    failed_requests = event_data["Failed_Requests"]
    http_method = str(event_data["HTTP_Method"]).upper()
    status_code = int(event_data["Status_Code"])

    # -----------------------------------------------------
    # W1 - REQUEST FLOODING
    # -----------------------------------------------------

    if request_count >= 5:
        triggered_rules.append(
            "W1_REQUEST_FLOODING"
        )

    # -----------------------------------------------------
    # W2 - REPEATED UNAUTHORIZED ACCESS
    # -----------------------------------------------------

    if (
        status_code in [401, 403]
        and failed_requests >= 2
    ):
        triggered_rules.append(
            "W2_UNAUTHORIZED_ACCESS"
        )

    # -----------------------------------------------------
    # W3 - ABNORMAL API / HTTP METHOD USAGE
    # -----------------------------------------------------

    unusual_methods = [
        "PUT",
        "DELETE",
        "TRACE",
        "CONNECT",
        "PATCH"
    ]

    if (
        http_method in unusual_methods
        and failed_requests >= 1
    ):
        triggered_rules.append(
            "W3_ABNORMAL_HTTP_METHOD"
        )

    # -----------------------------------------------------
    # W4 - SERVER ERROR WITH REPEATED FAILURES
    # -----------------------------------------------------

    if (
        500 <= status_code <= 599
        and failed_requests >= 2
    ):
        triggered_rules.append(
            "W4_SERVER_ERROR_PATTERN"
        )

    # -----------------------------------------------------
    # W5 - HIGH ML RISK
    # -----------------------------------------------------

    if risk_score >= 80:
        triggered_rules.append(
            "W5_HIGH_ML_RISK"
        )

    return triggered_rules


# ---------------------------------------------------------
# MODEL PATH
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_PATH = BASE_DIR / "models" / "Web_Node.pkl"


# ---------------------------------------------------------
# LOAD WEB MODEL
# ---------------------------------------------------------

def load_web_model():
    """
    Load the trained Web Node model once.
    """

    try:
        model = joblib.load(MODEL_PATH)
        print("Web model loaded successfully.")
        return model

    except Exception as error:
        print(f"Error loading Web model: {error}")
        return None


# ---------------------------------------------------------
# WEB PREDICTION
# ---------------------------------------------------------

def predict_web_event(model, event_data):
    """
    Prepare one web event, run the ML model,
    evaluate Web rules, and return a standardized
    SOC detection result.
    """

    required_features = [
        "bytes",
        "Request_Count",
        "Failed_Requests",
        "URL_Length",
        "URL_Depth",
        "HTTP_Method",
        "Status_Code"
    ]

    missing_features = [
        feature
        for feature in required_features
        if feature not in event_data
    ]

    if missing_features:
        raise ValueError(
            f"Missing web features: {missing_features}"
        )

    source_ip = event_data.get(
        "source_ip",
        "unknown"
    )

    input_data = pd.DataFrame(
        [[event_data[feature] for feature in required_features]],
        columns=required_features
    )

    prediction = model.predict(input_data)[0]

    classes = list(model.classes_)

    if 1 not in classes:
        raise ValueError(
            f"Attack class 1 not found in model classes: {classes}"
        )

    attack_class_index = classes.index(1)

    probabilities = model.predict_proba(
        input_data
    )[0]

    attack_probability = float(
        probabilities[attack_class_index]
    )

    risk_score = round(
        attack_probability * 100,
        4
    )

    triggered_rules = evaluate_web_rules(
        event_data,
        risk_score
    )

    detection_result = {
        "node": "web_node",
        "source_ip": source_ip,
        "prediction": int(prediction),
        "attack_type": "malicious_web_traffic",
        "ml_confidence": attack_probability,
        "risk_score": risk_score,
        "triggered_rules": triggered_rules,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat()
    }

    return detection_result


# ---------------------------------------------------------
# SEND DETECTION TO CENTRAL BACKEND
# ---------------------------------------------------------

def send_detection_to_backend(detection_result):
    """
    Send the Web Node result to the
    central Flask backend.
    """

    backend_url = (
        "http://127.0.0.1:5000/api/detections"
    )

    try:
        response = requests.post(
            backend_url,
            json=detection_result,
            timeout=5
        )

        if response.status_code in [200, 201]:
            print(
                "\nDetection sent to Central Backend successfully."
            )

        else:
            print(
                f"\nBackend returned status code: "
                f"{response.status_code}"
            )
            print(response.text)

    except requests.RequestException as error:
        print(
            f"\nCould not send detection to backend: {error}"
        )


# ---------------------------------------------------------
# TEST WEB NODE
# ---------------------------------------------------------

if __name__ == "__main__":

    web_model = load_web_model()

    if web_model is not None:

        test_event = {
            "source_ip": "91.99.72.15",
            "bytes": 1500,
            "Request_Count": 10,
            "Failed_Requests": 3,
            "URL_Length": 30,
            "URL_Depth": 2,
            "HTTP_Method": "GET",
            "Status_Code": 403
        }

        try:
            result = predict_web_event(
                web_model,
                test_event
            )

            print("\nWeb Node Output")
            print("----------------")

            for key, value in result.items():
                print(f"{key}: {value}")

            send_detection_to_backend(
                result
            )

        except Exception as error:
            print(
                f"\nPrediction error: {error}"
            )