from flask import Blueprint, render_template, request, redirect, url_for, session, Response
from werkzeug.security import check_password_hash
from database.db import query
import csv
import io

views_bp = Blueprint("views", __name__)

@views_bp.route("/")
def index():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    return redirect(url_for("views.dashboard"))

@views_bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        rows = query("SELECT * FROM users WHERE username=%s", (username,))
        user = rows[0] if rows else None
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            return redirect(url_for("views.dashboard"))
        error = "Invalid credentials"
    return render_template("login.html", error=error)

@views_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("views.login"))

@views_bp.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    return render_template(
        "dashboard.html",
        username=session.get("username"),
        role=session.get("role"),
        active_page="dashboard",
    )

@views_bp.route("/incident/<int:alert_id>")
def incident(alert_id):
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    rows = query("""SELECT a.*, l.message, l.raw_log
                    FROM alerts a LEFT JOIN security_logs l ON a.log_id=l.id
                    WHERE a.id=%s""", (alert_id,))
    alert = rows[0] if rows else None
    return render_template("incident.html", alert=alert)

# ---------------- NEW PAGES ----------------

@views_bp.route("/alerts")
def alerts_page():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    severity = request.args.get("severity", "")
    if severity in ("low", "medium", "high", "critical"):
        alerts = query("""SELECT id, alert_time, rule_name, severity, source_ip, username, description, status
                          FROM alerts WHERE severity=%s ORDER BY alert_time DESC LIMIT 200""", (severity,))
    else:
        alerts = query("""SELECT id, alert_time, rule_name, severity, source_ip, username, description, status
                          FROM alerts ORDER BY alert_time DESC LIMIT 200""")
    counts = query("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity")
    count_map = {r["severity"]: r["c"] for r in counts}
    return render_template("alerts.html", alerts=alerts, selected_severity=severity,
                           count_map=count_map, username=session.get("username"), active_page="alerts")

@views_bp.route("/logs")
def logs_page():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    q = request.args.get("q", "").strip()
    etype = request.args.get("type", "").strip()
    sql = """SELECT id, event_time, event_type, source_ip, username, host, severity, status, message
             FROM security_logs WHERE 1=1"""
    params = []
    if q:
        sql += " AND (source_ip LIKE %s OR username LIKE %s OR message LIKE %s)"
        params += [f"%{q}%", f"%{q}%", f"%{q}%"]
    if etype:
        sql += " AND event_type=%s"
        params.append(etype)
    sql += " ORDER BY event_time DESC LIMIT 300"
    logs = query(sql, tuple(params))
    types = query("SELECT DISTINCT event_type FROM security_logs ORDER BY event_type")
    return render_template("logs.html", logs=logs, search_query=q, selected_type=etype,
                           event_types=types, username=session.get("username"), active_page="logs")

@views_bp.route("/threat-intelligence")
def threat_intel_page():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    ips = query("""SELECT ip, attempts, blocked, country, lat, lng, last_seen
                   FROM ip_reputation ORDER BY attempts DESC""")
    blocked_count = query("SELECT COUNT(*) AS c FROM ip_reputation WHERE blocked=1")[0]["c"]
    total_ips = len(ips)
    return render_template("threat_intel.html", ips=ips, blocked_count=blocked_count,
                           total_ips=total_ips, username=session.get("username"), active_page="threat")

@views_bp.route("/reports")
def reports_page():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    total_logs = query("SELECT COUNT(*) AS c FROM security_logs")[0]["c"]
    total_alerts = query("SELECT COUNT(*) AS c FROM alerts")[0]["c"]
    blocked = query("SELECT COUNT(*) AS c FROM ip_reputation WHERE blocked=1")[0]["c"]
    by_severity = query("SELECT severity, COUNT(*) AS c FROM alerts GROUP BY severity")
    by_type = query("SELECT event_type, COUNT(*) AS c FROM security_logs GROUP BY event_type ORDER BY c DESC")
    top_ips = query("SELECT ip, attempts, country FROM ip_reputation ORDER BY attempts DESC LIMIT 5")
    return render_template("reports.html", total_logs=total_logs, total_alerts=total_alerts,
                           blocked=blocked, by_severity=by_severity, by_type=by_type, top_ips=top_ips,
                           username=session.get("username"), active_page="reports")

@views_bp.route("/reports/export/<string:kind>")
def export_csv(kind):
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    output = io.StringIO()
    writer = csv.writer(output)

    if kind == "alerts":
        writer.writerow(["ID", "Time", "Rule", "Severity", "Source IP", "Username", "Description", "Status"])
        for r in query("SELECT id, alert_time, rule_name, severity, source_ip, username, description, status FROM alerts ORDER BY alert_time DESC"):
            writer.writerow([r["id"], r["alert_time"], r["rule_name"], r["severity"], r["source_ip"], r["username"], r["description"], r["status"]])
        filename = "soc_alerts.csv"
    else:
        writer.writerow(["ID", "Time", "Event Type", "Source IP", "Username", "Host", "Severity", "Status", "Message"])
        for r in query("SELECT id, event_time, event_type, source_ip, username, host, severity, status, message FROM security_logs ORDER BY event_time DESC"):
            writer.writerow([r["id"], r["event_time"], r["event_type"], r["source_ip"], r["username"], r["host"], r["severity"], r["status"], r["message"]])
        filename = "soc_logs.csv"

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"}
    )

@views_bp.route("/settings")
def settings_page():
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    return render_template("settings.html", username=session.get("username"),
                           role=session.get("role"), active_page="settings")