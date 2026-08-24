import re
from datetime import datetime


def extract_ips(message):
    ip_pattern = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    return re.findall(ip_pattern, message)


def detect_event_type(message):
    text = message.lower()

    if "failed password" in text or "failed login" in text:
        return "failed_login"

    if "block" in text or "blocked" in text:
        return "firewall_block"

    if "connection" in text or "connect" in text:
        return "connection"

    if "login" in text:
        return "login"

    return "unknown"


def detect_severity(message, event_type):
    text = message.lower()

    if "critical" in text:
        return "critical"

    if event_type == "failed_login":
        return "medium"

    if event_type == "firewall_block":
        return "high"

    if event_type == "connection":
        return "low"

    return "low"


def parse_log(raw_message):
    ips = extract_ips(raw_message)

    source_ip = ips[0] if len(ips) >= 1 else None
    destination_ip = ips[1] if len(ips) >= 2 else None

    event_type = detect_event_type(raw_message)
    severity = detect_severity(raw_message, event_type)

    return {
        "timestamp": datetime.utcnow().isoformat(),
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "event_type": event_type,
        "severity": severity,
        "raw_message": raw_message,
        "parsed_data": {
            "ip_addresses": ips
        }
    }


if __name__ == "__main__":
    test_logs = [
        "Failed password for admin from 192.168.1.50 port 22 ssh2",
        "pfSense BLOCK 10.0.0.20 -> 8.8.8.8 port 443",
        "Connection from 172.16.0.10 to 192.168.1.100"
    ]

    for log in test_logs:
        print(parse_log(log))
        print("-" * 50)
