import math
import re
import urllib.parse

from backend.nodes.web.state_tracker import (
    web_state_tracker
)


SQLI_PATTERN = re.compile(
    r"(?:union\s+select|<script|eval\(|base64_decode|"
    r"\bor\s+['\"]?1['\"]?\s*=\s*['\"]?1['\"]?(?!\w)|"
    r"drop_table|select\s+.*\s+from|union\b)",
    re.IGNORECASE
)

PATH_TRAVERSAL_PATTERN = re.compile(
    r"(?:\.\.\/|/etc/passwd|wp-config|\.env|\.git/|"
    r"phpmyadmin|cmd=|exec\()",
    re.IGNORECASE
)


def double_decode_url(path):
    first_decode = urllib.parse.unquote(
        str(path)
    )

    second_decode = urllib.parse.unquote(
        first_decode
    )

    return second_decode


def calculate_url_depth(path):
    clean_path = str(path).split("?")[0]

    segments = [
        segment
        for segment in clean_path.split("/")
        if segment
    ]

    return len(segments)


def build_web_features(event_data):
    """
    Build the exact 9 features expected by
    the new LightGBM regression Web model.
    """

    required_fields = [
        "source_ip",
        "method",
        "path",
        "status_code",
        "bytes",
        "timestamp"
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in event_data
    ]

    if missing_fields:
        raise ValueError(
            f"Missing web event fields: {missing_fields}"
        )

    source_ip = str(
        event_data["source_ip"]
    )

    method = str(
        event_data["method"]
    ).upper()

    raw_path = str(
        event_data["path"]
    )

    decoded_path = double_decode_url(
        raw_path
    )

    status_code = int(
        event_data["status_code"]
    )

    bytes_sent = max(
        0,
        int(event_data["bytes"])
    )

    timestamp = event_data[
        "timestamp"
    ]

    state = web_state_tracker.update(
        source_ip=source_ip,
        status_code=status_code,
        timestamp=timestamp
    )

    request_count = int(
        state["Request_Count"]
    )

    failed_requests = int(
        state["Failed_Requests"]
    )

    log_req_count = math.log1p(
        request_count
    )

    failure_ratio = (
        failed_requests
        / (request_count + 1e-5)
    )

    has_sqli = int(
        bool(
            SQLI_PATTERN.search(
                decoded_path
            )
        )
    )

    has_path_traversal = int(
        bool(
            PATH_TRAVERSAL_PATTERN.search(
                decoded_path
            )
        )
    )

    features = {
        "log_bytes": math.log1p(
            bytes_sent
        ),

        "log_req_count": (
            log_req_count
        ),

        "failure_ratio": (
            failure_ratio
        ),

        "URL_Length": len(
            decoded_path
        ),

        "URL_Depth": (
            calculate_url_depth(
                decoded_path
            )
        ),

        "has_sqli": has_sqli,

        "has_path_traversal": (
            has_path_traversal
        ),

        "HTTP_Method": method,

        "Status_Code": (
            status_code
        )
    }

    return features