from pathlib import Path

import joblib
import pandas as pd

from .feature_builder import FEATURE_NAMES


MODEL_PATH = (
    Path(__file__).resolve().parents[3]
    / "models"
    / "Auth_Node.pkl"
)


def load_auth_model():
    """
    Load the updated Authentication model artifact.

    The artifact is a dictionary containing:
    - model
    - feature_cols
    """

    try:
        artifact = joblib.load(
            MODEL_PATH
        )

        if not isinstance(
            artifact,
            dict
        ):
            raise ValueError(
                "Updated Auth model artifact "
                "must be a dictionary."
            )

        if "model" not in artifact:
            raise ValueError(
                "Auth model artifact is missing "
                "'model'."
            )

        if "feature_cols" not in artifact:
            raise ValueError(
                "Auth model artifact is missing "
                "'feature_cols'."
            )

        print(
            "Updated Authentication model "
            "loaded successfully."
        )

        print(
            f"Authentication model features: "
            f"{artifact['feature_cols']}"
        )

        return artifact

    except Exception as error:
        raise RuntimeError(
            f"Could not load Authentication model "
            f"at {MODEL_PATH}: {error}"
        ) from error


AUTH_ARTIFACT = load_auth_model()

AUTH_MODEL = AUTH_ARTIFACT[
    "model"
]

MODEL_FEATURES = list(
    AUTH_ARTIFACT[
        "feature_cols"
    ]
)


def get_risk_policy(
    attack_probability
):
    """
    Convert continuous Auth risk probability
    into the documented risk tier/action.
    """

    if attack_probability < 0.20:
        return {
            "risk_level": "LOW",
            "action": "ALLOW"
        }

    if attack_probability < 0.50:
        return {
            "risk_level": "MEDIUM",
            "action": "CAPTCHA"
        }

    if attack_probability < 0.80:
        return {
            "risk_level": "HIGH",
            "action": "MFA"
        }

    return {
        "risk_level": "CRITICAL",
        "action": "BLOCK"
    }


def predict_auth_event(features):
    """
    Run the updated XGBRegressor Auth model
    and return continuous risk scoring.
    """

    missing = [
        name
        for name in MODEL_FEATURES
        if name not in features
    ]

    if missing:
        raise ValueError(
            f"Missing authentication features: "
            f"{missing}"
        )

    input_data = pd.DataFrame(
        [[
            features[name]
            for name in MODEL_FEATURES
        ]],
        columns=MODEL_FEATURES,
    )

    # -----------------------------------------------------
    # DEBUG: EXACT INPUT SENT TO MODEL
    # -----------------------------------------------------

    print(
        "\nAUTH MODEL INPUT"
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
    # CONTINUOUS RISK PREDICTION
    # -----------------------------------------------------

    attack_probability = float(
        AUTH_MODEL.predict(
            input_data
        )[0]
    )

    # Safety clamp
    attack_probability = max(
        0.0,
        min(
            attack_probability,
            1.0
        )
    )

    risk_score = round(
        attack_probability * 100,
        4
    )

    policy = get_risk_policy(
        attack_probability
    )

    # Keep a binary prediction field for
    # compatibility with the common SOC format.
    #
    # We consider HIGH and CRITICAL risk
    # suspicious for SOC purposes.
    prediction = int(
        attack_probability >= 0.50
    )

    # -----------------------------------------------------
    # DEBUG: EXACT MODEL OUTPUT
    # -----------------------------------------------------

    print(
        "\nAUTH MODEL OUTPUT"
    )

    print(
        "--------------------------------"
    )

    print(
        f"Continuous risk probability: "
        f"{attack_probability}"
    )

    print(
        f"Risk score: "
        f"{risk_score}"
    )

    print(
        f"Risk level: "
        f"{policy['risk_level']}"
    )

    print(
        f"Action: "
        f"{policy['action']}"
    )

    print(
        f"SOC prediction: "
        f"{prediction}"
    )

    print(
        "--------------------------------\n"
    )

    return {
        "prediction": prediction,
        "ml_confidence":
            attack_probability,
        "risk_score":
            risk_score,
        "risk_level":
            policy["risk_level"],
        "action":
            policy["action"],
    }