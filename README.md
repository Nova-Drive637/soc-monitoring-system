# SOC Monitoring & Threat Detection System

**Project 4** — A web-based Security Operations Center (SOC) platform that collects and analyses security logs, identifies suspicious activities, and displays security alerts through an interactive dashboard.

---

## Main Objective

Build a web-based security monitoring platform that:
- Collects and analyses security logs
- Identifies suspicious activities
- Detects threats and generates alerts
- Displays real-time security statistics through an interactive dashboard

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3.12 | Backend and detection logic |
| Flask | Web application framework |
| Linux / auth.log | Security log environment |
| Wazuh | Security monitoring (optional API adapter) |
| HTML, CSS, JS | Dashboard frontend |
| MySQL / MariaDB | Store alerts and records |
| Chart.js | Threat statistics charts |
| Leaflet.js | Global threat map |

---

## Main Features

1. **Security log monitoring** — ingests and stores security events
2. **Suspicious login detection** — flags unusual login patterns
3. **Failed login attempt tracking** — brute-force detection (3+ failed logins in 60 min)
4. **IP address monitoring** — tracks attempts per IP and blocks attackers
5. **Threat detection and alerts** — rule-based detection engine
6. **Security statistics dashboard** — KPIs, donut/line charts, world threat map
7. **Incident investigation** — click any alert to view full details and raw log

---

## Project Structure
