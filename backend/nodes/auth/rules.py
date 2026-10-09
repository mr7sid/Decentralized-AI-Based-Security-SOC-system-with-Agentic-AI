def evaluate_auth_rules(features, risk_score):
    """
    Evaluate Authentication behavioral rules
    using the updated Auth feature set.

    risk_score is expected as 0-100.
    """

    triggered_rules = []

    failed_logins = int(
        features["Failed-login-count"]
    )

    users_targeted = int(
        features["Number-of-users-targeted"]
    )

    login_successful = int(
        features["Login-Successful"]
    )

    failure_ratio = float(
        features["Failure-Ratio"]
    )

    # -----------------------------------------------------
    # A1 - BRUTE FORCE
    # -----------------------------------------------------

    if failed_logins >= 5:
        triggered_rules.append(
            "A1_BRUTE_FORCE"
        )

    # -----------------------------------------------------
    # A2 - PASSWORD SPRAY
    # -----------------------------------------------------

    if (
        failed_logins >= 3
        and users_targeted >= 3
    ):
        triggered_rules.append(
            "A2_PASSWORD_SPRAY"
        )

    # -----------------------------------------------------
    # A3 - FAILURES FOLLOWED BY SUCCESS
    # -----------------------------------------------------

    if (
        failed_logins >= 3
        and login_successful == 1
    ):
        triggered_rules.append(
            "A3_FAILURE_THEN_SUCCESS"
        )

    # -----------------------------------------------------
    # A4 - HIGH FAILURE RATIO
    # -----------------------------------------------------

    if (
        failed_logins >= 3
        and failure_ratio >= 0.75
    ):
        triggered_rules.append(
            "A4_HIGH_FAILURE_RATIO"
        )

    # -----------------------------------------------------
    # A5 - HIGH ML RISK
    # -----------------------------------------------------

    if risk_score >= 80:
        triggered_rules.append(
            "A5_HIGH_ML_RISK"
        )

    return triggered_rules