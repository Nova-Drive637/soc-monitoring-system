from flask import Flask
from config import Config
from routes.views import views_bp
from routes.api import api_bp

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    with app.app_context():
        from services.simulator import seed_demo_data
        from database.db import query
        from werkzeug.security import generate_password_hash

        if query("SELECT COUNT(*) AS c FROM users")[0]["c"] == 0:
            query(
                "INSERT INTO users (username, password_hash, full_name, role) VALUES (%s,%s,%s,%s)",
                ("admin", generate_password_hash("admin123"), "SOC Admin", "admin"),
                fetch=False,
            )
            query(
                "INSERT INTO users (username, password_hash, full_name, role) VALUES (%s,%s,%s,%s)",
                ("analyst", generate_password_hash("analyst123"), "SOC Analyst", "analyst"),
                fetch=False,
            )
        seed_demo_data()

app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

application = app