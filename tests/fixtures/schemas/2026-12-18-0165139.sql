-- NetWatch database schema at commit 0165139 (2026-12-18), before versioned migrations.

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    destination_ip TEXT NOT NULL,
    protocol TEXT NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    packet_length INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL
        CHECK (
            severity IN (
                'LOW',
                'MEDIUM',
                'HIGH',
                'CRITICAL'
            )
        ),
    message TEXT NOT NULL,
    source_ip TEXT,
    created_at TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    mac_address TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    hostname TEXT,
    hostname_source TEXT
);

-- Cihazların bağlandığı alan adları. Her cihaz,
-- alan adı ve saat için tek satır tutulur; böylece
-- tablo her istekte büyümez.
CREATE TABLE IF NOT EXISTS domain_visits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_ip TEXT NOT NULL,
    domain TEXT NOT NULL,
    source TEXT NOT NULL,
    period_start TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE (device_ip, domain, period_start)
);

CREATE TABLE IF NOT EXISTS settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_packets_captured_at
    ON packets(captured_at);

CREATE INDEX IF NOT EXISTS idx_packets_source_ip
    ON packets(source_ip);

CREATE INDEX IF NOT EXISTS idx_packets_destination_ip
    ON packets(destination_ip);

CREATE INDEX IF NOT EXISTS idx_packets_protocol
    ON packets(protocol);

CREATE INDEX IF NOT EXISTS idx_alerts_created_at
    ON alerts(created_at);

CREATE INDEX IF NOT EXISTS idx_alerts_source_ip
    ON alerts(source_ip);

CREATE INDEX IF NOT EXISTS idx_alerts_type
    ON alerts(alert_type);

CREATE INDEX IF NOT EXISTS idx_domain_visits_last_seen
    ON domain_visits(last_seen);

CREATE INDEX IF NOT EXISTS idx_domain_visits_domain
    ON domain_visits(domain);
