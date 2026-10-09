import os
from pathlib import Path

import joblib
import numpy as np
import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[3]

MODEL_PATH = (
    BASE_DIR
    / "models"
    / "Web_Node.pkl"
)


WEB_THRESHOLD = float(
    os.getenv(
        "WEB_MODEL_THRESHOLD",
        "0.40"
    )
)


WEB_FEATURES = [
    "log_bytes",
    "log_req_count",
    "failure_ratio",
    "URL_Length",
    "URL_Depth",
    "has_sqli",
    "has_path_traversal",
    "HTTP_Method",
    "Status_Code"
]


def load_web_model():
    try:
        model = joblib.load(
            MODEL_PATH
        )

        print(
            "Web severity model loaded successfully."
        )

        return model

    except Exception as error:
        print(
            f"Error loading Web model: {error}"
        )

        return None


web_model = load_web_model()


def predict_web_features(features):
    """
    Run the native LightGBM severity regressor.
    """

    if web_model is None:
        raise RuntimeError(
            "Web model is not loaded."
        )

    missing_features = [
        feature
        for feature in WEB_FEATURES
        if feature not in features
    ]

    if missing_features:
        raise ValueError(
            f"Missing Web model features: "
            f"{missing_features}"
        )

    input_data = pd.DataFrame(
        [[
            features[feature]
            for feature in WEB_FEATURES
        ]],
        columns=WEB_FEATURES
    )

    raw_score = float(
        web_model.predict(
            input_data
        )[0]
    )

    clipped_score = float(
        np.clip(
            raw_score,
            0.0,
            1.0
        )
    )

    prediction = int(
        clipped_score
        >= WEB_THRESHOLD
    )

    risk_score = round(
        clipped_score * 100,
        4
    )

    return {
        "prediction": prediction,
        "ml_confidence": clipped_score,
        "risk_score": risk_score,
        "threshold": WEB_THRESHOLD
    }