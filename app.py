from flask import Flask
from config import Config
from routes.views import views_bp
from routes.api import api_bp

def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp)

    return app

app = create_app()
application = app

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)