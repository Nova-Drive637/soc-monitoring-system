import requests
from config import Config

class WazuhClient:
    def __init__(self):
        self.base = Config.WAZUH_API_URL.rstrip("/") if Config.WAZUH_API_URL else ""
        self.user = Config.WAZUH_API_USER
        self.password = Config.WAZUH_API_PASSWORD

    @property
    def configured(self):
        return bool(self.base)

    def fetch_alerts(self, limit=20):
        if not self.configured:
            return []
        try:
            r = requests.get(
                f"{self.base}/alerts",
                auth=(self.user, self.password),
                params={"limit": limit},
                timeout=5,
                verify=False,
            )
            r.raise_for_status()
            return r.json().get("data", {}).get("affected_items", [])
        except Exception as e:
            print("[WazuhClient] error:", e)
            return []