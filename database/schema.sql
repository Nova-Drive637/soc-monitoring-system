USE soc_db;

CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    username VARCHAR(64) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(128),
    role ENUM('admin','analyst') DEFAULT 'analyst',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS security_logs (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_time DATETIME NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    source_ip VARCHAR(45),
    username VARCHAR(64),
    host VARCHAR(128),
    severity ENUM('low','medium','high','critical') DEFAULT 'low',
    message TEXT,
    raw_log TEXT,
    status ENUM('new','blocked','monitored','resolved') DEFAULT 'new',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_event_time (event_time),
    INDEX idx_source_ip (source_ip),
    INDEX idx_severity (severity)
);

CREATE TABLE IF NOT EXISTS alerts (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    alert_time DATETIME NOT NULL,
    rule_name VARCHAR(128) NOT NULL,
    severity ENUM('low','medium','high','critical') NOT NULL,
    source_ip VARCHAR(45),
    username VARCHAR(64),
    description TEXT,
    status ENUM('open','investigating','resolved') DEFAULT 'open',
    log_id BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (log_id) REFERENCES security_logs(id) ON DELETE SET NULL,
    INDEX idx_alert_time (alert_time),
    INDEX idx_status (status)
);

CREATE TABLE IF NOT EXISTS ip_reputation (
    ip VARCHAR(45) PRIMARY KEY,
    attempts INT DEFAULT 0,
    blocked TINYINT(1) DEFAULT 0,
    country VARCHAR(64) DEFAULT 'Unknown',
    lat DECIMAL(9,6) DEFAULT NULL,
    lng DECIMAL(9,6) DEFAULT NULL,
    last_seen DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS incidents (
    id INT AUTO_INCREMENT PRIMARY KEY,
    alert_id BIGINT,
    title VARCHAR(255),
    assigned_to INT,
    status ENUM('open','investigating','resolved') DEFAULT 'open',
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL,
    FOREIGN KEY (assigned_to) REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS system_health (
    id INT AUTO_INCREMENT PRIMARY KEY,
    recorded_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    security_score INT DEFAULT 98,
    database_score INT DEFAULT 97,
    detection_score INT DEFAULT 99,
    network_score INT DEFAULT 96
);