import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.getenv("FLASK_SECRET_KEY", "dev-secret-change-me")
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_PORT = int(os.getenv("DB_PORT", 3306))
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")
    DB_NAME = os.getenv("DB_NAME", "soc_db")
    WAZUH_API_URL = os.getenv("WAZUH_API_URL", "")
    WAZUH_API_USER = os.getenv("WAZUH_API_USER", "")
    WAZUH_API_PASSWORD = os.getenv("WAZUH_API_PASSWORD", "")