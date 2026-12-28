from datetime import datetime
from database.db import query

FAILED_LOGIN_THRESHOLD = 3
FAILED_LOGIN_WINDOW_MIN = 60

def ingest_event(event):
    severity = event.get("severity", "low")
    log_id = query(
        """INSERT INTO security_logs
           (event_time, event_type, source_ip, username, host, severity, message, raw_log, status)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            event.get("event_time", datetime.now()),
            event.get("event_type"),
            event.get("source_ip"),
            event.get("username"),
            event.get("host"),
            severity,
            event.get("message"),
            event.get("raw_log"),
            "new",
        ),
        fetch=False,
    )

    if event.get("source_ip"):
        query(
            """INSERT INTO ip_reputation (ip, attempts, last_seen)
               VALUES (%s, 1, NOW())
               ON DUPLICATE KEY UPDATE attempts = attempts + 1, last_seen = NOW()""",
            (event["source_ip"],),
            fetch=False,
        )

    alert_id = _apply_rules(event, log_id)
    return log_id, alert_id

def _apply_rules(event, log_id):
    etype = event.get("event_type")
    ip = event.get("source_ip")
    alert_id = None

    if etype == "failed_login" and ip:
        rows = query(
            """SELECT COUNT(*) AS c FROM security_logs
               WHERE source_ip=%s AND event_type='failed_login'
                 AND event_time >= (NOW() - INTERVAL %s MINUTE)""",
            (ip, FAILED_LOGIN_WINDOW_MIN),
        )
        count = rows[0]["c"] if rows else 0
        if count >= FAILED_LOGIN_THRESHOLD:
            alert_id = _create_alert(
                "Brute Force Login", "high", ip, event.get("username"),
                f"{count} failed logins from {ip} in {FAILED_LOGIN_WINDOW_MIN} min", log_id,
            )
            query("UPDATE ip_reputation SET blocked=1 WHERE ip=%s", (ip,), fetch=False)

    elif etype == "malware_detected":
        alert_id = _create_alert(
            "Malware Detected", "critical", ip, event.get("username"),
            event.get("message", "Malware detected"), log_id,
        )

    elif etype == "port_scan":
        alert_id = _create_alert(
            "Port Scan Attempt", "medium", ip, event.get("username"),
            event.get("message", "Port scan detected"), log_id,
        )

    elif etype == "suspicious_activity":
        alert_id = _create_alert(
            "Suspicious Activity", "medium", ip, event.get("username"),
            event.get("message", "Suspicious activity"), log_id,
        )

    return alert_id

def _create_alert(rule, severity, ip, username, description, log_id):
    return query(
        """INSERT INTO alerts
           (alert_time, rule_name, severity, source_ip, username, description, status, log_id)
           VALUES (NOW(), %s, %s, %s, %s, %s, 'open', %s)""",
        (rule, severity, ip, username, description, log_id),
        fetch=False,
    )