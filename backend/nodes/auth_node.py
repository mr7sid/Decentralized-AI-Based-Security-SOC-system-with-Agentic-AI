from pathlib import Path
from datetime import datetime, timezone
import ipaddress
import requests

import joblib
import pandas as pd


# ---------------------------------------------------------
# AUTHENTICATION RULE ENGINE
# ---------------------------------------------------------

def evaluate_auth_rules(event_data, risk_score):
    """
    Evaluate authentication-specific SOC rules.

    Returns a list containing every rule
    triggered by the current authentication event.
    """

    triggered_rules = []

    failed_logins = event_data["Failed-login-count"]
    users_targeted = event_data["Number-of-users-targeted"]
    login_successful = event_data["Login-Successful"]
    attack_ip = event_data["Is-Attack-IP"]

    # A1 - repeated login failures
    if failed_logins >= 5:
        triggered_rules.append(
            "A1_BRUTE_FORCE"
        )

    # A2 - password spray
    if (
        failed_logins >= 3
        and users_targeted >= 3
    ):
        triggered_rules.append(
            "A2_PASSWORD_SPRAY"
        )

    # A3 - failed attempts followed by success
    if (
        failed_logins >= 3
        and login_successful == 1
    ):
        triggered_rules.append(
            "A3_FAILURE_THEN_SUCCESS"
        )

    # A4 - suspicious / known attack IP
    if (
        attack_ip == 1
        and failed_logins >= 2
    ):
        triggered_rules.append(
            "A4_ATTACK_IP_AUTH_ACTIVITY"
        )

    # A5 - high ML risk
    if risk_score >= 80:
        triggered_rules.append(
            "A5_HIGH_ML_RISK"
        )

    return triggered_rules


# ---------------------------------------------------------
# MODEL PATH
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_PATH = BASE_DIR / "models" / "Auth_Node.pkl"


# ---------------------------------------------------------
# LOAD AUTHENTICATION MODEL
# ---------------------------------------------------------

def load_auth_model():
    """
    Load the trained Authentication Node model once.
    """

    try:
        model = joblib.load(MODEL_PATH)
        print("Authentication model loaded successfully.")
        return model

    except Exception as error:
        print(f"Error loading Authentication model: {error}")
        return None


# ---------------------------------------------------------
# IP PREPROCESSING
# ---------------------------------------------------------

def convert_ip_to_integer(ip_address):
    """
    Convert a readable IP address into the integer
    representation used during model training.
    """

    try:
        return int(ipaddress.ip_address(ip_address))

    except ValueError:
        raise ValueError(f"Invalid IP address: {ip_address}")


# ---------------------------------------------------------
# AUTHENTICATION PREDICTION
# ---------------------------------------------------------

def predict_auth_event(model, event_data):
    """
    Prepare one authentication event, run the ML model,
    evaluate authentication rules, and return a
    standardized SOC detection result.
    """

    required_features = [
        "IP-Address",
        "Device-Type",
        "Login-Successful",
        "Is-Attack-IP",
        "Login-Hour",
        "Failed-login-count",
        "Successful-login-count",
        "Number-of-users-targeted"
    ]

    # Check all required features exist.
    missing_features = [
        feature
        for feature in required_features
        if feature not in event_data
    ]

    if missing_features:
        raise ValueError(
            f"Missing authentication features: {missing_features}"
        )

    # Keep original readable IP.
    source_ip = event_data["IP-Address"]

    # Copy event so original stays unchanged.
    processed_event = event_data.copy()

    # Convert IP only for ML input.
    processed_event["IP-Address"] = convert_ip_to_integer(
        source_ip
    )

    # Create DataFrame in exact training feature order.
    input_data = pd.DataFrame(
        [[processed_event[feature] for feature in required_features]],
        columns=required_features
    )

    # ML class prediction.
    prediction = model.predict(input_data)[0]

    # Get attack probability for class 1.
    classes = list(model.classes_)

    if 1 not in classes:
        raise ValueError(
            f"Attack class 1 not found in model classes: {classes}"
        )

    attack_class_index = classes.index(1)

    probabilities = model.predict_proba(input_data)[0]

    attack_probability = float(
        probabilities[attack_class_index]
    )

    # Convert ML probability to percentage.
    risk_score = round(
        attack_probability * 100,
        4
    )

    # Evaluate rule-based detections.
    triggered_rules = evaluate_auth_rules(
        event_data,
        risk_score
    )

    # Standardized SOC output.
    detection_result = {
        "node": "authentication_node",
        "source_ip": source_ip,
        "prediction": int(prediction),
        "attack_type": "account_takeover",
        "ml_confidence": attack_probability,
        "risk_score": risk_score,
        "triggered_rules": triggered_rules,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    return detection_result


# ---------------------------------------------------------
# SEND DETECTION TO CENTRAL BACKEND
# ---------------------------------------------------------

def send_detection_to_backend(detection_result):
    """
    Send the Authentication Node result
    to the central Flask backend.
    """

    backend_url = "http://127.0.0.1:5000/api/detections"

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
# TEST AUTHENTICATION NODE
# ---------------------------------------------------------

if __name__ == "__main__":

    auth_model = load_auth_model()

    if auth_model is not None:

        test_event = {
            "IP-Address": "185.220.101.5",
            "Device-Type": 0,
            "Login-Successful": 0,
            "Is-Attack-IP": 1,
            "Login-Hour": 3,
            "Failed-login-count": 25,
            "Successful-login-count": 0,
            "Number-of-users-targeted": 12
        }

        try:

            result = predict_auth_event(
                auth_model,
                test_event
            )

            print("\nAuthentication Node Output")
            print("--------------------------")

            for key, value in result.items():
                print(f"{key}: {value}")

            # Keep this disabled for now.
            # We will update PostgreSQL first so it
            # can store triggered_rules.
            #
            send_detection_to_backend(result)

        except Exception as error:
            print(f"\nPrediction error: {error}")