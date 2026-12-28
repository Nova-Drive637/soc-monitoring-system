import re
from datetime import datetime

SSHD_FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")
SSHD_ACCEPTED = re.compile(r"Accepted \S+ for (\S+) from (\S+)")

def parse_auth_line(line, host="localhost"):
    line = line.strip()
    if not line:
        return None

    m = SSHD_FAILED.search(line)
    if m:
        return {
            "event_time": datetime.now(),
            "event_type": "failed_login",
            "source_ip": m.group(2),
            "username": m.group(1),
            "host": host,
            "severity": "high",
            "message": f"Failed login for {m.group(1)} from {m.group(2)}",
            "raw_log": line,
        }

    m = SSHD_ACCEPTED.search(line)
    if m:
        return {
            "event_time": datetime.now(),
            "event_type": "successful_login",
            "source_ip": m.group(2),
            "username": m.group(1),
            "host": host,
            "severity": "low",
            "message": f"Successful login for {m.group(1)} from {m.group(2)}",
            "raw_log": line,
        }

    return None