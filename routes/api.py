from flask import Blueprint, jsonify, request, session
from database.db import query
import random
from datetime import datetime
from werkzeug.security import generate_password_hash
from services.detection import ingest_event

api_bp = Blueprint("api", __name__, url_prefix="/api")

def _is_admin():
    return session.get("role") == "admin"

@api_bp.route("/kpis")
def kpis():
    total_events = query("SELECT COUNT(*) AS c FROM security_logs")[0]["c"]
    alerts = query("SELECT COUNT(*) AS c FROM alerts")[0]["c"]
    blocked = query("SELECT COUNT(*) AS c FROM ip_reputation WHERE blocked=1")[0]["c"]
    users = query("SELECT COUNT(DISTINCT username) AS c FROM security_logs")[0]["c"]
    return jsonify({
        "total_events": total_events,
        "security_alerts": alerts,
        "threats_blocked": blocked,
        "active_users": users,
    })

@api_bp.route("/threat-stats")
def threat_stats():
    rows = query("SELECT event_type, COUNT(*) AS c FROM security_logs GROUP BY event_type")
    return jsonify([{"label": r["event_type"], "value": r["c"]} for r in rows])

@api_bp.route("/weekly")
def weekly():
    rows = query("""SELECT DAYOFWEEK(event_time) AS d, COUNT(*) AS c
                    FROM security_logs
                    WHERE event_time >= (NOW() - INTERVAL 7 DAY)
                    GROUP BY d ORDER BY d""")
    days = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"]
    data = {r["d"]: r["c"] for r in rows}
    return jsonify([{"day": days[i-1], "value": data.get(i, 0)} for i in range(1, 8)])

@api_bp.route("/recent-alerts")
def recent_alerts():
    rows = query("""SELECT id, alert_time, rule_name, severity, source_ip, description, status
                    FROM alerts ORDER BY alert_time DESC LIMIT 10""")
    return jsonify(rows)

@api_bp.route("/top-ips")
def top_ips():
    rows = query("""SELECT ip, attempts, blocked, country, lat, lng
                    FROM ip_reputation ORDER BY attempts DESC LIMIT 10""")
    return jsonify(rows)

@api_bp.route("/logs")
def logs():
    rows = query("""SELECT id, event_time, event_type, source_ip, username, severity, status
                    FROM security_logs ORDER BY event_time DESC LIMIT 15""")
    return jsonify(rows)

@api_bp.route("/health")
def health():
    r = query("""SELECT security_score, database_score, detection_score, network_score
                 FROM system_health ORDER BY recorded_at DESC LIMIT 1""")
    if not r:
        return jsonify({"security_score": 98, "database_score": 97,
                        "detection_score": 99, "network_score": 96})
    return jsonify(r[0])

@api_bp.route("/map")
def map_points():
    rows = query("""SELECT ip, country, lat, lng, attempts,
                    (SELECT severity FROM security_logs sl
                     WHERE sl.source_ip = ip_reputation.ip
                     ORDER BY event_time DESC LIMIT 1) AS severity
                    FROM ip_reputation
                    WHERE lat IS NOT NULL AND lng IS NOT NULL""")
    return jsonify(rows)


# ---------------- SIMULATE ATTACK (ADMIN ONLY) ----------------

SIM_IPS = [
    ("185.220.101.45", "Russia", 55.7558, 37.6173),
    ("45.83.220.11",   "Netherlands", 52.3676, 4.9041),
    ("103.72.12.45",   "India", 28.6139, 77.2090),
    ("78.46.23.91",    "Germany", 52.5200, 13.4050),
    ("91.203.45.67",   "Netherlands", 52.3676, 4.9041),
    ("141.98.10.99",   "Lithuania", 54.6872, 25.2797),
    ("5.188.206.14",   "Russia", 55.7558, 37.6173),
    ("192.168.1.88",   "Local", 0, 0),
]

SIM_EVENTS = [
    ("failed_login", "high"),
    ("failed_login", "high"),
    ("malware_detected", "critical"),
    ("port_scan", "medium"),
    ("suspicious_activity", "medium"),
    ("successful_login", "low"),
]

@api_bp.route("/simulate", methods=["POST"])
def simulate():
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401
    if not _is_admin():
        return jsonify({"error": "admin only"}), 403

    created = 0
    new_alerts = 0
    now = datetime.now()

    ip, country, lat, lng = random.choice(SIM_IPS[:7])
    for _ in range(6):
        _, aid = ingest_event({
            "event_time": now,
            "event_type": "failed_login",
            "source_ip": ip,
            "username": random.choice(["root", "admin", "ubuntu", "test"]),
            "host": "soc-lab",
            "severity": "high",
            "message": f"Failed login attempt from {ip}",
            "raw_log": "simulated brute force",
        })
        created += 1
        if aid:
            new_alerts += 1

    query(
        "UPDATE ip_reputation SET country=%s, lat=%s, lng=%s WHERE ip=%s",
        (country, lat, lng, ip),
        fetch=False,
    )

    for _ in range(6):
        etype, sev = random.choice(SIM_EVENTS)
        sip, scountry, slat, slng = random.choice(SIM_IPS)
        _, aid = ingest_event({
            "event_time": now,
            "event_type": etype,
            "source_ip": sip,
            "username": random.choice(["admin", "root", "karan", "oracle"]),
            "host": "soc-lab",
            "severity": sev,
            "message": f"{etype} from {sip}",
            "raw_log": f"simulated {etype}",
        })
        created += 1
        if aid:
            new_alerts += 1
        query(
            "UPDATE ip_reputation SET country=%s, lat=%s, lng=%s WHERE ip=%s",
            (scountry, slat, slng, sip),
            fetch=False,
        )

    return jsonify({"created": created, "alerts": new_alerts, "attacker_ip": ip})


# ---------------- USER MANAGEMENT (ADMIN ONLY) ----------------

@api_bp.route("/users", methods=["GET"])
def list_users():
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401
    if not _is_admin():
        return jsonify({"error": "admin only"}), 403
    rows = query("SELECT id, username, full_name, role, created_at FROM users ORDER BY id")
    return jsonify(rows)

@api_bp.route("/users", methods=["POST"])
def add_user():
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401
    if not _is_admin():
        return jsonify({"error": "admin only"}), 403
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    full_name = (data.get("full_name") or username).strip()
    role = data.get("role", "analyst")
    if role not in ("admin", "analyst"):
        role = "analyst"
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400

    existing = query("SELECT id FROM users WHERE username=%s", (username,))
    if existing:
        return jsonify({"error": "username already exists"}), 400

    query(
        "INSERT INTO users (username, password_hash, full_name, role) VALUES (%s,%s,%s,%s)",
        (username, generate_password_hash(password), full_name, role),
        fetch=False,
    )
    return jsonify({"ok": True})

@api_bp.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    if "user_id" not in session:
        return jsonify({"error": "login required"}), 401
    if not _is_admin():
        return jsonify({"error": "admin only"}), 403
    if int(session["user_id"]) == int(user_id):
        return jsonify({"error": "cannot delete the currently logged-in user"}), 400

    # Guard: prevent deleting the last remaining admin account
    role_rows = query("SELECT role FROM users WHERE id=%s", (user_id,))
    if role_rows and role_rows[0]["role"] == "admin":
        admin_count = query("SELECT COUNT(*) AS c FROM users WHERE role='admin'")[0]["c"]
        if admin_count <= 1:
            return jsonify({"error": "cannot delete the last admin account"}), 400

    rows = query("SELECT id FROM users WHERE id=%s", (user_id,))
    if not rows:
        return jsonify({"error": "user not found"}), 404
    query("DELETE FROM users WHERE id=%s", (user_id,), fetch=False)
    return jsonify({"ok": True})