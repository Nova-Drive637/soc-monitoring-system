import random
from datetime import datetime, timedelta
from services.detection import ingest_event
from database.db import query

IPS = [
    ("185.199.110.23", "Russia", 55.7558, 37.6173),
    ("91.203.45.67", "Netherlands", 52.3676, 4.9041),
    ("103.72.12.45", "India", 28.6139, 77.2090),
    ("78.46.23.91", "Germany", 52.5200, 13.4050),
    ("192.168.1.88", "Local", 0, 0),
]
USERS = ["admin", "root", "ubuntu", "test", "oracle", "karan"]
EVENTS = [
    ("failed_login", "high"),
    ("failed_login", "high"),
    ("successful_login", "low"),
    ("malware_detected", "critical"),
    ("port_scan", "medium"),
    ("suspicious_activity", "medium"),
]

def seed_demo_data():
    existing = query("SELECT COUNT(*) AS c FROM security_logs")[0]["c"]
    if existing > 0:
        return

    now = datetime.now()

    # 1) Normal random events
    for _ in range(100):
        etype, sev = random.choice(EVENTS)
        ip, country, lat, lng = random.choice(IPS)
        user = random.choice(USERS)
        t = now - timedelta(minutes=random.randint(0, 60 * 24))
        ingest_event({
            "event_time": t,
            "event_type": etype,
            "source_ip": ip,
            "username": user,
            "host": "soc-lab",
            "severity": sev,
            "message": f"{etype} for {user} from {ip}",
            "raw_log": f"simulated {etype}",
        })
        query(
            "UPDATE ip_reputation SET country=%s, lat=%s, lng=%s WHERE ip=%s",
            (country, lat, lng, ip),
            fetch=False,
        )

    # 2) Brute-force bursts per IP so threshold (3 failed logins in 60 min) is reached
    for ip, country, lat, lng in IPS[:4]:
        for _ in range(6):
            t = now - timedelta(minutes=random.randint(1, 30))
            ingest_event({
                "event_time": t,
                "event_type": "failed_login",
                "source_ip": ip,
                "username": "root",
                "host": "soc-lab",
                "severity": "high",
                "message": f"Failed login for root from {ip}",
                "raw_log": "brute force simulation",
            })
        query(
            "UPDATE ip_reputation SET country=%s, lat=%s, lng=%s WHERE ip=%s",
            (country, lat, lng, ip),
            fetch=False,
        )

    # 3) System health rows
    if query("SELECT COUNT(*) AS c FROM system_health")[0]["c"] == 0:
        for _ in range(24):
            query(
                """INSERT INTO system_health
                   (security_score, database_score, detection_score, network_score)
                   VALUES (%s,%s,%s,%s)""",
                (random.randint(95, 99), random.randint(94, 98),
                 random.randint(96, 100), random.randint(92, 97)),
                fetch=False,
            )