from pathlib import Path
import traceback

import joblib
import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[3]

MODEL_PATH = (
    BASE_DIR
    / "models"
    / "Network_Node.pkl"
)


NETWORK_FEATURES = [
    "Is_Well_Known_Port",
    "Is_Registered_Port",
    "Is_Ephemeral_Port",
    "Protocol",
    "Packet count",
    "Bytes transferred",
    "Connection duration",
    "Number of destinations",
    "SYN flag count",
    "RST flag count",
    "Hour-Spend",
    "Flow Packets/s",
    "ACK Flag Count",
    "Bytes_Per_Packet",
    "SYN_Ratio",
    "RST_Ratio"
]


def load_network_model():
    """
    Load the updated trained Network ML model.
    """

    try:
        model = joblib.load(
            MODEL_PATH
        )

        print(
            "Updated Network model loaded successfully."
        )

        return model

    except Exception as error:

        print(
            "Network model loading failed."
        )

        print(
            f"Model path: {MODEL_PATH}"
        )

        print(
            f"Error type: {type(error).__name__}"
        )

        print(
            f"Error message: {repr(error)}"
        )

        print(
            "\nFULL TRACEBACK"
        )

        print(
            "--------------------------------"
        )

        traceback.print_exc()

        print(
            "--------------------------------"
        )

        return None


network_model = load_network_model()


def predict_network_features(features):
    """
    Run the updated Network ML model
    against the exact 16 features.
    """

    if network_model is None:
        raise RuntimeError(
            "Network model is not loaded."
        )

    missing_features = [
        feature
        for feature in NETWORK_FEATURES
        if feature not in features
    ]

    if missing_features:
        raise ValueError(
            f"Missing Network model features: "
            f"{missing_features}"
        )

    input_data = pd.DataFrame(
        [[
            features[feature]
            for feature in NETWORK_FEATURES
        ]],
        columns=NETWORK_FEATURES
    )

    # -----------------------------------------------------
    # DEBUG: EXACT INPUT SENT TO MODEL
    # -----------------------------------------------------

    print(
        "\nNETWORK MODEL INPUT"
    )

    print(
        "--------------------------------"
    )

    print(
        input_data.to_string(
            index=False
        )
    )

    # -----------------------------------------------------
    # MODEL PREDICTION
    # -----------------------------------------------------

    prediction = int(
        network_model.predict(
            input_data
        )[0]
    )

    probabilities = (
        network_model.predict_proba(
            input_data
        )[0]
    )

    classes = list(
        network_model.classes_
    )

    if 1 not in classes:
        raise ValueError(
            f"Attack class 1 does not exist. "
            f"Model classes: {classes}"
        )

    attack_index = classes.index(
        1
    )

    attack_probability = float(
        probabilities[
            attack_index
        ]
    )

    risk_score = round(
        attack_probability * 100,
        4
    )

    # -----------------------------------------------------
    # DEBUG: EXACT MODEL OUTPUT
    # -----------------------------------------------------

    print(
        "\nNETWORK MODEL OUTPUT"
    )

    print(
        "--------------------------------"
    )

    print(
        f"Prediction: {prediction}"
    )

    print(
        f"Model classes: {classes}"
    )

    print(
        f"Class probabilities: "
        f"{probabilities}"
    )

    print(
        f"Attack probability: "
        f"{attack_probability}"
    )

    print(
        f"Risk score: "
        f"{risk_score}"
    )

    print(
        "--------------------------------\n"
    )

    return {
        "prediction": prediction,
        "ml_confidence": attack_probability,
        "risk_score": risk_score
    }