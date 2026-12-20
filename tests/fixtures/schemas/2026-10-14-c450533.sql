-- NetWatch database schema at commit c450533 (2026-10-14), before versioned migrations.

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
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    mac_address TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0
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
