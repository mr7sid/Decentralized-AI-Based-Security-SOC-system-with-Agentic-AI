from pathlib import Path
from datetime import datetime, timezone
import requests

import joblib
import pandas as pd


# ---------------------------------------------------------
# NETWORK RULE ENGINE
# ---------------------------------------------------------

def evaluate_network_rules(event_data, risk_score):
    """
    Evaluate network-specific SOC rules.

    Returns a list containing every rule
    triggered by the current network event.
    """

    triggered_rules = []

    number_of_destinations = event_data["Number of destinations"]
    syn_count = event_data["SYN flag count"]
    rst_count = event_data["RST flag count"]
    ack_count = event_data["ACK Flag Count"]

    # -----------------------------------------------------
    # N1 - DESTINATION SWEEP
    # -----------------------------------------------------

    if number_of_destinations >= 5:
        triggered_rules.append(
            "N1_DESTINATION_SWEEP"
        )

    # -----------------------------------------------------
    # N2 - SYN SCAN PATTERN
    # -----------------------------------------------------

    if (
        syn_count >= 5
        and ack_count <= 1
    ):
        triggered_rules.append(
            "N2_SYN_SCAN_PATTERN"
        )

    # -----------------------------------------------------
    # N3 - RST BURST
    # -----------------------------------------------------

    if rst_count >= 5:
        triggered_rules.append(
            "N3_RST_BURST"
        )

    # -----------------------------------------------------
    # N4 - HIGH ML RISK
    # -----------------------------------------------------

    if risk_score >= 80:
        triggered_rules.append(
            "N4_HIGH_ML_RISK"
        )

    return triggered_rules


# ---------------------------------------------------------
# MODEL PATH
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]
MODEL_PATH = BASE_DIR / "models" / "Network_Node1.pkl"


# ---------------------------------------------------------
# LOAD NETWORK MODEL
# ---------------------------------------------------------

def load_network_model():
    """
    Load the trained Network Node model once.
    """

    try:
        model = joblib.load(MODEL_PATH)
        print("Network model loaded successfully.")
        return model

    except Exception as error:
        print(f"Error loading Network model: {error}")
        return None


# ---------------------------------------------------------
# NETWORK PREDICTION
# ---------------------------------------------------------

def predict_network_event(model, event_data):
    """
    Prepare one network event, run the ML model,
    evaluate network rules, and return a
    standardized SOC detection result.
    """

    required_features = [
        "Source port",
        "Destination port",
        "Protocol",
        "Packet count",
        "Bytes transferred",
        "Connection duration",
        "Number of destinations",
        "SYN flag count",
        "RST flag count",
        "Hour-Spend",
        "Flow Packets/s",
        "ACK Flag Count"
    ]

    # Check that all 12 ML features are available.
    missing_features = [
        feature
        for feature in required_features
        if feature not in event_data
    ]

    if missing_features:
        raise ValueError(
            f"Missing network features: {missing_features}"
        )

    # source_ip is metadata for correlation.
    # It is NOT sent into the ML model.
    source_ip = event_data.get("source_ip", "unknown")

    # Build the DataFrame using the exact feature order
    # expected by the trained model.
    input_data = pd.DataFrame(
        [[event_data[feature] for feature in required_features]],
        columns=required_features
    )

    # Run model prediction.
    prediction = model.predict(input_data)[0]

    # Find probability belonging to attack class 1.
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

    risk_score = round(
        attack_probability * 100,
        4
    )

    # Evaluate network-specific rules.
    triggered_rules = evaluate_network_rules(
        event_data,
        risk_score
    )

    # Create the same standardized structure
    # used by the Authentication Node.
    detection_result = {
        "node": "network_node",
        "source_ip": source_ip,
        "prediction": int(prediction),
        "attack_type": "network_intrusion",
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
    Send the Network Node result to the
    central Flask backend.
    """

    backend_url = "http://127.0.0.1:5000/api/detections"

    try:
        response = requests.post(
            backend_url,
            json=detection_result,
            timeout=5
        )

        if response.status_code in [200, 201]:
            print("\nDetection sent to Central Backend successfully.")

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
# TEST NETWORK NODE
# ---------------------------------------------------------

if __name__ == "__main__":

    network_model = load_network_model()

    if network_model is not None:

        # Temporary test event designed to trigger
        # the Network rule engine.
        test_event = {
            "source_ip": "192.168.10.9",
            "Source port": 443,
            "Destination port": 22,
            "Protocol": 6,
            "Packet count": 20,
            "Bytes transferred": 500,
            "Connection duration": 1000,
            "Number of destinations": 8,
            "SYN flag count": 6,
            "RST flag count": 5,
            "Hour-Spend": 3,
            "Flow Packets/s": 6000.0,
            "ACK Flag Count": 0
        }

        try:
            result = predict_network_event(
                network_model,
                test_event
            )

            print("\nNetwork Node Output")
            print("-------------------")

            for key, value in result.items():
                print(f"{key}: {value}")

            # Keep disabled for now.
            # PostgreSQL does not yet store triggered_rules.
            #
            send_detection_to_backend(result)

        except Exception as error:
            print(f"\nPrediction error: {error}")