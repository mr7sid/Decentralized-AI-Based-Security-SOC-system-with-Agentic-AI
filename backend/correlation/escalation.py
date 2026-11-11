"""Bounded sustained single-node escalation. Does not change ML or base weights."""
from datetime import timedelta, timezone
import os


def threshold(name, default, lower, upper):
    value = int(os.getenv('SOC_' + name, default))
    if not lower <= value <= upper: raise ValueError('Scoring setting out of range: ' + name)
    return value


def sustained_floor(events, end_time):
    seconds = threshold('SUSTAINED_WINDOW_SECONDS', 120, 30, 600)
    def utc(value): return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    end_time = utc(end_time)
    start = end_time - timedelta(seconds=seconds)
    recent = [r for r in events if start <= utc(r.timestamp) <= end_time]
    floor, reasons = 0, []
    auth = [r for r in recent if r.node == 'authentication_node']
    failed = [r for r in auth if (getattr(r,'canonical_payload',None) or {}).get('behavior',{}).get('login_failed') is True]
    high = threshold('AUTH_SUSTAINED_HIGH_COUNT', 10, 5, 100)
    critical = threshold('AUTH_SUSTAINED_CRITICAL_COUNT', 20, high+1, 200)
    maximum = threshold('AUTH_SUSTAINED_MAX_COUNT', 25, critical, 300)
    # Require concentrated actual failures, not cumulative lifetime ML counters.
    if failed and len(failed)/len(auth) >= .9 and any('A1_BRUTE_FORCE' in (r.triggered_rules or []) for r in failed):
        floor = 100 if len(failed) >= maximum else 90 if len(failed) >= critical else 75 if len(failed) >= high else 0
        if floor: reasons.append(f'Sustained authentication: {len(failed)} actual failures / {len(auth)} attempts in {seconds}s; floor {floor}')
    web = [r for r in recent if r.node == 'web_node' and {'W1_SQLI_OR_XSS_PATTERN','W2_PATH_TRAVERSAL_PATTERN'} <= set(r.triggered_rules or [])]
    corroborated = any('W5_ML_CORROBORATED' in (r.triggered_rules or []) or 'W3_HIGH_FAILURE_RATIO' in (r.triggered_rules or [])
                       or (r.prediction == 1 and r.risk_score >= 75) for r in web)
    web_count = threshold('WEB_SUSTAINED_CRITICAL_COUNT', 5, 3, 100)
    if len(web) >= web_count and corroborated:
        floor = 100; reasons.append(f'Sustained web: {len(web)} dual-pattern observations with model or repeated-failure corroboration in {seconds}s; floor 100')
    network_rules = {'N3_SYN_FLOOD','N3_RST_BURST','N3_PORT_SCAN_SUSPECTED'}
    network = [r for r in recent if r.node == 'network_node' and r.prediction == 1 and r.risk_score >= 85
               and network_rules & set(r.triggered_rules or [])
               and (len(network_rules & set(r.triggered_rules or [])) >= 2 or r.ml_confidence >= .9)]
    network_count = threshold('NETWORK_SUSTAINED_CRITICAL_COUNT', 3, 3, 100)
    if len(network) >= network_count:
        floor = 100; reasons.append(f'Sustained network: {len(network)} high-risk, corroborated attack flows in {seconds}s; floor 100')
    return floor, reasons
