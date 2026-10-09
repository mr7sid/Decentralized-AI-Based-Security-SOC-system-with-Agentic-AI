"""Controlled threat-IP list for Authentication Node testing."""

KNOWN_THREAT_IPS = set()


def is_attack_ip(source_ip):
    return int(source_ip in KNOWN_THREAT_IPS)
