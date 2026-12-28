from flask import Blueprint, render_template, request, redirect, url_for, session
from werkzeug.security import check_password_hash
from database.db import query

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
    return render_template("dashboard.html", username=session.get("username"))

@views_bp.route("/incident/<int:alert_id>")
def incident(alert_id):
    if "user_id" not in session:
        return redirect(url_for("views.login"))
    rows = query("""SELECT a.*, l.message, l.raw_log
                    FROM alerts a LEFT JOIN security_logs l ON a.log_id=l.id
                    WHERE a.id=%s""", (alert_id,))
    alert = rows[0] if rows else None
    return render_template("incident.html", alert=alert)