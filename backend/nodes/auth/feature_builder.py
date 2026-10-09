import math
from datetime import datetime

from .device_parser import device_type_value


FEATURE_NAMES = [
    "Device-Type",
    "Login-Successful",
    "Login-Hour",
    "Failed-login-count",
    "Successful-login-count",
    "Number-of-users-targeted",
    "Failure-Ratio",
    "Log-Failed-Count",
    "Log-Users-Targeted",
]


def build_features(event, state):
    """
    Build the exact 9 features expected by
    the updated Auth_Node.pkl model.
    """

    timestamp = datetime.fromisoformat(
        event["timestamp"].replace(
            "Z",
            "+00:00"
        )
    )

    failed_count = int(
        state["failed_login_count"]
    )

    successful_count = int(
        state["successful_login_count"]
    )

    users_targeted = int(
        state["number_of_users_targeted"]
    )

    failure_ratio = (
        failed_count
        / (
            failed_count
            + successful_count
            + 1.0
        )
    )

    log_failed_count = math.log1p(
        failed_count
    )

    log_users_targeted = math.log1p(
        users_targeted
    )

    return {
        "Device-Type": device_type_value(
            event["user_agent"]
        ),

        "Login-Successful": int(
            event["login_successful"]
        ),

        "Login-Hour": int(
            timestamp.hour
        ),

        "Failed-login-count":
            failed_count,

        "Successful-login-count":
            successful_count,

        "Number-of-users-targeted":
            users_targeted,

        "Failure-Ratio":
            failure_ratio,

        "Log-Failed-Count":
            log_failed_count,

        "Log-Users-Targeted":
            log_users_targeted,
    }