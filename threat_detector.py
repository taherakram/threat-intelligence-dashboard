from datetime import datetime, timedelta

from sqlalchemy import select, func

from database import engine
from schema import logs
from blacklist_store import is_blacklisted


FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_SECONDS = 60


def classify_severity(score):

    if score <= 30:
        return "low"

    if score <= 60:
        return "medium"

    if score <= 80:
        return "high"

    return "critical"


def check_blacklisted_ip(source_ip):

    if source_ip and is_blacklisted(source_ip):

        return {
            "matched": True,
            "score": 50,
            "reason": f"Source IP {source_ip} is blacklisted"
        }

    return {
        "matched": False,
        "score": 0
    }


def check_failed_logins(source_ip):

    if not source_ip:

        return {
            "matched": False,
            "score": 0
        }

    now = datetime.utcnow()

    window_start = now - timedelta(
        seconds=FAILED_LOGIN_WINDOW_SECONDS
    )

    with engine.connect() as connection:

        count = connection.execute(
            select(func.count(logs.c.id))
            .where(
                logs.c.source_ip == source_ip,
                logs.c.event_type == "failed_login",
                logs.c.timestamp >= window_start
            )
        ).scalar() or 0


    if count >= FAILED_LOGIN_THRESHOLD:

        return {
            "matched": True,
            "score": 30,
            "reason": (
                f"{count} failed login attempts detected "
                f"from IP {source_ip} within 1 minute"
            )
        }


    return {
        "matched": False,
        "score": 0
    }


def check_firewall_block(event_type, source_ip):

    if event_type == "firewall_block":

        return {
            "matched": True,
            "score": 20,
            "reason": (
                f"Firewall blocked activity from "
                f"{source_ip or 'unknown IP'}"
            )
        }


    return {
        "matched": False,
        "score": 0
    }


def check_port_scan(parsed_log):

    raw_message = parsed_log.get(
        "raw_message",
        ""
    ).lower()

    source_ip = parsed_log.get(
        "source_ip"
    )


    if (
        "port scan" in raw_message
        or "portscan" in raw_message
        or "scanning ports" in raw_message
    ):

        return {
            "matched": True,
            "score": 40,
            "reason": (
                f"Port scanning activity detected from "
                f"{source_ip or 'unknown IP'}"
            )
        }


    return {
        "matched": False,
        "score": 0
    }


def detect_threat(parsed_log):

    source_ip = parsed_log.get("source_ip")
    event_type = parsed_log.get("event_type")

    score = 0
    reasons = []
    threat_types = []


    blacklist_result = check_blacklisted_ip(
        source_ip
    )

    if blacklist_result["matched"]:

        score += blacklist_result["score"]

        reasons.append(
            blacklist_result["reason"]
        )

        threat_types.append(
            "blacklisted_ip"
        )


    if event_type == "failed_login":

        failed_login_result = check_failed_logins(
            source_ip
        )

        if failed_login_result["matched"]:

            score += failed_login_result["score"]

            reasons.append(
                failed_login_result["reason"]
            )

            threat_types.append(
                "multiple_failed_logins"
            )


    firewall_result = check_firewall_block(
        event_type,
        source_ip
    )

    if firewall_result["matched"]:

        score += firewall_result["score"]

        reasons.append(
            firewall_result["reason"]
        )

        threat_types.append(
            "firewall_block"
        )


    port_scan_result = check_port_scan(
        parsed_log
    )

    if port_scan_result["matched"]:

        score += port_scan_result["score"]

        reasons.append(
            port_scan_result["reason"]
        )

        threat_types.append(
            "port_scan"
        )


    score = min(score, 100)


    if score == 0:

        return {
            "matched": False,
            "threat_score": 0,
            "severity": "low"
        }


    return {
        "matched": True,
        "threat_type": "+".join(threat_types),
        "threat_score": score,
        "severity": classify_severity(score),
        "description": "; ".join(reasons)
    }
