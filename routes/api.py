from flask import Blueprint, jsonify
from database.db import query

api_bp = Blueprint("api", __name__, url_prefix="/api")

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