def evaluate_web_rules(
    features,
    risk_score
):
    """
    Evaluate Web behavioral rules.

    The rule engine provides deterministic security
    signals alongside the Web ML severity score.
    """

    triggered_rules = []

    failure_ratio = float(
        features["failure_ratio"]
    )

    log_req_count = float(
        features["log_req_count"]
    )

    http_method = str(
        features["HTTP_Method"]
    ).upper()

    status_code = int(
        features["Status_Code"]
    )

    has_sqli = int(
        features["has_sqli"]
    )

    has_path_traversal = int(
        features[
            "has_path_traversal"
        ]
    )

    # -----------------------------------------------------
    # W1 - SQL INJECTION / XSS-LIKE PAYLOAD
    # -----------------------------------------------------

    if has_sqli == 1:
        triggered_rules.append(
            "W1_SQLI_OR_XSS_PATTERN"
        )

    # -----------------------------------------------------
    # W2 - PATH TRAVERSAL PATTERN
    # -----------------------------------------------------

    if has_path_traversal == 1:
        triggered_rules.append(
            "W2_PATH_TRAVERSAL_PATTERN"
        )

    # -----------------------------------------------------
    # W3 - REPEATED FAILED REQUEST PATTERN
    # -----------------------------------------------------
    #
    # Do not trigger on a single 404/400.
    #
    # log_req_count = log1p(Request_Count)
    #
    # log1p(5) is approximately 1.79, so this means
    # roughly 5 or more requests have occurred in the
    # rolling 30-second window.
    #
    # We additionally require at least 50% of those
    # requests to be failures.
    # -----------------------------------------------------

    if (
        failure_ratio >= 0.5
        and log_req_count >= 1.79
        and status_code >= 400
    ):
        triggered_rules.append(
            "W3_HIGH_FAILURE_RATIO"
        )

    # -----------------------------------------------------
    # W4 - ABNORMAL HTTP METHOD
    # -----------------------------------------------------

    unusual_methods = {
        "PUT",
        "DELETE",
        "TRACE",
        "CONNECT",
        "PATCH"
    }

    if (
        http_method in unusual_methods
        and status_code >= 400
    ):
        triggered_rules.append(
            "W4_ABNORMAL_HTTP_METHOD"
        )

    # -----------------------------------------------------
    # W5 - ML CORROBORATION
    # -----------------------------------------------------
    #
    # The ML score by itself does not create this rule.
    # Another behavioral rule must already be present.
    # -----------------------------------------------------

    if (
        risk_score >= 40
        and len(triggered_rules) >= 1
    ):
        triggered_rules.append(
            "W5_ML_CORROBORATED"
        )

    return triggered_rules