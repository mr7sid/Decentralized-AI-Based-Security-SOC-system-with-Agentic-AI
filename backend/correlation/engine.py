from datetime import timedelta

from database.models import Detection


ACTIVE_WINDOW_MINUTES = 10
HISTORY_WINDOW_MINUTES = 60


WEIGHTS = {
    "LOW_RISK_NODE": 3,
    "MEDIUM_RISK_NODE": 10,
    "HIGH_RISK_NODE": 20,
    "CRITICAL_RISK_NODE": 35,

    "NODE_RULE_EVIDENCE": 15,

    "REPEATED_ACTIVITY": 15,

    "TWO_NODES": 20,
    "THREE_NODES": 35,

    "MULTI_STAGE_PATTERN": 25,

    "HISTORY_SUSPICIOUS": 10,
}


def _risk_weight(risk_score):
    """
    Convert the strongest risk from one node
    into correlation evidence.
    """

    risk_score = float(risk_score)

    if risk_score >= 80:
        return WEIGHTS["CRITICAL_RISK_NODE"]

    if risk_score >= 50:
        return WEIGHTS["HIGH_RISK_NODE"]

    if risk_score >= 20:
        return WEIGHTS["MEDIUM_RISK_NODE"]

    if risk_score >= 10:
        return WEIGHTS["LOW_RISK_NODE"]

    return 0


def _severity_from_score(score):
    """
    Map correlation score to severity.
    """

    if score >= 80:
        return "CRITICAL"

    if score >= 60:
        return "HIGH"

    if score >= 30:
        return "MEDIUM"

    return "LOW"


def _get_recent_detections(
    source_ip,
    end_time,
    minutes
):
    """
    Query detections for one source IP
    inside a time window.
    """

    start_time = (
        end_time
        - timedelta(
            minutes=minutes
        )
    )

    return (
        Detection.query
        .filter(
            Detection.source_ip == source_ip,
            Detection.timestamp >= start_time,
            Detection.timestamp <= end_time
        )
        .order_by(
            Detection.timestamp.asc()
        )
        .all()
    )


def _meaningful_detection(detection):
    """
    Ignore extremely low-risk benign noise.
    """

    return (
        float(detection.risk_score) >= 10
        or detection.prediction == 1
        or len(
            detection.triggered_rules or []
        ) > 0
    )


def _group_by_node(detections):
    """
    Group detections by security node.
    """

    grouped = {}

    for detection in detections:

        if detection.node not in grouped:
            grouped[detection.node] = []

        grouped[detection.node].append(
            detection
        )

    return grouped


def _detect_attack_chain(detections):
    """
    Detect a simple attack progression:

    Network
        ->
    Authentication
        ->
    Web
    """

    network_seen = False
    auth_seen_after_network = False

    for detection in detections:

        if detection.node == "network_node":
            network_seen = True

        elif (
            detection.node == "authentication_node"
            and network_seen
        ):
            auth_seen_after_network = True

        elif (
            detection.node == "web_node"
            and auth_seen_after_network
        ):
            return True

    return False


def correlate_detection(detection):
    """
    Correlate one new detection with recent
    activity from the same source IP.

    Important:
    Each node contributes its strongest evidence
    only once per active correlation window.
    """

    source_ip = detection.source_ip
    current_time = detection.timestamp

    # -----------------------------------------------------
    # 1. ACTIVE WINDOW
    # -----------------------------------------------------

    active_detections = _get_recent_detections(
        source_ip=source_ip,
        end_time=current_time,
        minutes=ACTIVE_WINDOW_MINUTES
    )

    all_active_observations = list(active_detections)
    active_detections = [
        item
        for item in active_detections
        if _meaningful_detection(item)
    ]

    # -----------------------------------------------------
    # 2. HISTORY WINDOW
    # -----------------------------------------------------

    historical_detections = _get_recent_detections(
        source_ip=source_ip,
        end_time=current_time,
        minutes=HISTORY_WINDOW_MINUTES
    )

    historical_detections = [
        item
        for item in historical_detections
        if _meaningful_detection(item)
    ]

    # -----------------------------------------------------
    # 3. GROUP ACTIVE EVIDENCE BY NODE
    # -----------------------------------------------------

    grouped = _group_by_node(
        active_detections
    )

    nodes = sorted(
        grouped.keys()
    )

    node_count = len(
        nodes
    )

    event_count = len(
        active_detections
    )

    attack_types = sorted({
        item.attack_type
        for item in active_detections
    })

    detection_ids = [
        item.id
        for item in active_detections
    ]

    score = 0
    reasons = []

    node_summaries = {}

    # -----------------------------------------------------
    # 4. SCORE EACH NODE ONCE
    # -----------------------------------------------------

    for node_name, node_events in grouped.items():

        strongest_event = max(
            node_events,
            key=lambda item:
                float(item.risk_score)
        )

        strongest_risk = float(
            strongest_event.risk_score
        )

        risk_points = _risk_weight(
            strongest_risk
        )

        score += risk_points

        if risk_points > 0:
            reasons.append(
                f"{node_name} strongest risk "
                f"{strongest_risk:.2f} "
                f"(+{risk_points})"
            )

        # ---------------------------------------------
        # Rule evidence for this node
        # ---------------------------------------------

        node_rules = set()

        for item in node_events:

            for rule in (
                item.triggered_rules or []
            ):
                node_rules.add(
                    rule
                )

        if node_rules:

            score += WEIGHTS[
                "NODE_RULE_EVIDENCE"
            ]

            reasons.append(
                f"{node_name} triggered "
                f"{len(node_rules)} unique rule(s) "
                f"(+{WEIGHTS['NODE_RULE_EVIDENCE']})"
            )

        # ---------------------------------------------
        # Repeated behavior bonus
        # ---------------------------------------------

        if len(node_events) >= 3:

            score += WEIGHTS[
                "REPEATED_ACTIVITY"
            ]

            reasons.append(
                f"{node_name} showed repeated "
                f"suspicious activity "
                f"({len(node_events)} events) "
                f"(+{WEIGHTS['REPEATED_ACTIVITY']})"
            )

        node_summaries[
            node_name
        ] = {
            "event_count":
                len(node_events),

            "strongest_risk_score":
                round(
                    strongest_risk,
                    4
                ),

            "rules":
                sorted(
                    node_rules
                ),

            "strongest_detection_id":
                strongest_event.id
        }

    # -----------------------------------------------------
    # 5. CROSS-NODE ESCALATION
    # -----------------------------------------------------

    if node_count >= 3:

        score += WEIGHTS[
            "THREE_NODES"
        ]

        reasons.append(
            "Suspicious evidence across "
            "all 3 security nodes "
            f"(+{WEIGHTS['THREE_NODES']})"
        )

    elif node_count == 2:

        score += WEIGHTS[
            "TWO_NODES"
        ]

        reasons.append(
            "Suspicious evidence across "
            "2 security nodes "
            f"(+{WEIGHTS['TWO_NODES']})"
        )

    # -----------------------------------------------------
    # 6. MULTI-STAGE ATTACK CHAIN
    # -----------------------------------------------------

    multi_stage = _detect_attack_chain(
        active_detections
    )

    if multi_stage:

        score += WEIGHTS[
            "MULTI_STAGE_PATTERN"
        ]

        reasons.append(
            "Multi-stage sequence detected: "
            "network -> authentication -> web "
            f"(+{WEIGHTS['MULTI_STAGE_PATTERN']})"
        )

    # -----------------------------------------------------
    # 7. HISTORICAL MEMORY
    # -----------------------------------------------------

    active_ids = {
        item.id
        for item in active_detections
    }

    older_history = [
        item
        for item in historical_detections
        if item.id not in active_ids
    ]

    if older_history:

        score += WEIGHTS[
            "HISTORY_SUSPICIOUS"
        ]

        reasons.append(
            "Source IP has meaningful "
            "suspicious history in the last "
            f"{HISTORY_WINDOW_MINUTES} minutes "
            f"(+{WEIGHTS['HISTORY_SUSPICIOUS']})"
        )

    # -----------------------------------------------------
    # 8. FINAL SCORE
    # -----------------------------------------------------

    from backend.correlation.escalation import sustained_floor
    floor, escalation_reasons = sustained_floor(all_active_observations, detection.timestamp)
    score = max(score, floor)
    reasons.extend(escalation_reasons)
    score = min(
        round(
            float(score),
            2
        ),
        100.0
    )

    severity = _severity_from_score(
        score
    )

    correlated = (
        node_count >= 2
        or score >= 30
    )

    # -----------------------------------------------------
    # 9. RETURN CLEAN RESULT
    # -----------------------------------------------------

    return {
        "source_ip":
            source_ip,

        "correlated":
            correlated,

        "correlation_risk_score":
            score,

        "severity":
            severity,

        "nodes_involved":
            nodes,

        "node_count":
            node_count,

        "event_count":
            event_count,

        "node_summaries":
            node_summaries,

        "attack_types":
            attack_types,

        "multi_stage_attack":
            multi_stage,

        "detection_ids":
            detection_ids,
                    "triggered_rules": sorted({
            rule
            for event in active_detections
            for rule in (event.triggered_rules or [])
        }),

        "active_window_minutes":
            ACTIVE_WINDOW_MINUTES,

        "history_window_minutes":
            HISTORY_WINDOW_MINUTES,

        "reasons":
            reasons
    }
