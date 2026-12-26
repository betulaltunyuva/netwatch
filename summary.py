"""
Günlük özet.

NETWATCH_SUMMARY_TIME ayarlıysa (ör. 08:00) NetWatch her gün o
saatte son 24 saatin özetini e-postayla ve/veya telefona gönderir:
uyarı sayıları, en sık uyarılar, yeni cihazlar ve en çok trafik
yapan cihazlar. NetWatch o saatte açık değilse özet aynı gün
açıldığında gönderilir. Gönderim günü veritabanına kaydedilir;
NetWatch yeniden başlatılsa da günde bir kez gönderilir.
"""

import re
from datetime import datetime, timedelta
from typing import Any

from database import get_connection

SUMMARY_HOURS = 24

# Listelenen en fazla öğe (en sık uyarılar, cihazlar).
TOP_COUNT = 3
MAX_NEW_DEVICES = 10

LAST_SENT_KEY = "summary.last_sent"

TIME_PATTERN = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


def parse_summary_time(value: str) -> tuple[int, int] | None:
    """ "08:00" -> (8, 0); geçersizse None."""

    match = TIME_PATTERN.fullmatch(value.strip())

    if match is None:
        return None

    return int(match.group(1)), int(match.group(2))


def read_last_sent() -> str | None:
    """Özetin en son gönderildiği gün (YYYY-AA-GG)."""

    with get_connection() as connection:
        row = connection.execute(
            "SELECT setting_value FROM settings WHERE setting_key = ?",
            [LAST_SENT_KEY],
        ).fetchone()

    return row[0] if row else None


def save_last_sent(day: str) -> None:
    with get_connection() as connection:
        connection.execute(
            """
            INSERT INTO settings (setting_key, setting_value) VALUES (?, ?)
            ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value
            """,
            [LAST_SENT_KEY, day],
        )


def collect_summary(now: datetime | None = None) -> dict[str, Any]:
    """Son 24 saatin uyarı, cihaz ve trafik özeti."""

    now = now or datetime.now()
    start = (now - timedelta(hours=SUMMARY_HOURS)).strftime(TIME_FORMAT)
    end = now.strftime(TIME_FORMAT)
    period = [start, end]

    with get_connection() as connection:
        severity_rows = connection.execute(
            """
            SELECT severity, COUNT(*) AS count FROM alerts
            WHERE created_at >= ? AND created_at <= ?
            GROUP BY severity
            """,
            period,
        ).fetchall()

        type_rows = connection.execute(
            """
            SELECT alert_type, COUNT(*) AS count FROM alerts
            WHERE created_at >= ? AND created_at <= ?
            GROUP BY alert_type ORDER BY count DESC, alert_type LIMIT ?
            """,
            [*period, TOP_COUNT],
        ).fetchall()

        source_rows = connection.execute(
            """
            SELECT source_ip, COUNT(*) AS count FROM alerts
            WHERE created_at >= ? AND created_at <= ? AND source_ip IS NOT NULL
            GROUP BY source_ip ORDER BY count DESC, source_ip LIMIT ?
            """,
            [*period, TOP_COUNT],
        ).fetchall()

        unseen = connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
        ).fetchone()[0]

        active_devices = connection.execute(
            "SELECT COUNT(*) FROM devices WHERE last_seen >= ?", [start]
        ).fetchone()[0]

        new_device_count = connection.execute(
            "SELECT COUNT(*) FROM devices WHERE first_seen >= ?", [start]
        ).fetchone()[0]

        new_device_rows = connection.execute(
            """
            SELECT ip_address, hostname FROM devices
            WHERE first_seen >= ? ORDER BY first_seen, ip_address LIMIT ?
            """,
            [start, MAX_NEW_DEVICES],
        ).fetchall()

        packet_count = connection.execute(
            "SELECT COUNT(*) FROM packets WHERE captured_at >= ? AND captured_at <= ?",
            period,
        ).fetchone()[0]

        # Yalnızca ağdaki cihazlar; internetteki sunucular sayılmaz.
        busiest_rows = connection.execute(
            """
            SELECT packets.source_ip, COUNT(*) AS count
            FROM packets
            JOIN devices ON devices.ip_address = packets.source_ip
            WHERE packets.captured_at >= ? AND packets.captured_at <= ?
            GROUP BY packets.source_ip
            ORDER BY count DESC, packets.source_ip
            LIMIT ?
            """,
            [*period, TOP_COUNT],
        ).fetchall()

    severities = {row["severity"]: row["count"] for row in severity_rows}

    return {
        "start": start,
        "end": end,
        "alerts": sum(severities.values()),
        "severities": {
            level: severities.get(level, 0)
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "unseen_alerts": unseen,
        "top_types": [(row["alert_type"], row["count"]) for row in type_rows],
        "top_sources": [(row["source_ip"], row["count"]) for row in source_rows],
        "active_devices": active_devices,
        "new_device_count": new_device_count,
        "new_devices": [
            (row["ip_address"], row["hostname"]) for row in new_device_rows
        ],
        "packets": packet_count,
        "busiest": [(row["source_ip"], row["count"]) for row in busiest_rows],
    }


def plural(count: int, word: str) -> str:
    return f"{count:,} {word}" + ("" if count == 1 else "s")


def format_summary(data: dict[str, Any]) -> tuple[str, str]:
    """Özet başlığı ve düz metin gövdesi."""

    alerts = data["alerts"]
    new_devices = data["new_device_count"]

    if alerts or new_devices:
        title = (
            f"NetWatch daily summary: {plural(alerts, 'alert')}, "
            f"{plural(new_devices, 'new device')}"
        )
    else:
        title = "NetWatch daily summary: all quiet"

    lines = [f"{data['start'][:16]} to {data['end'][:16]}", ""]

    if alerts:
        levels = ", ".join(
            f"{level.title()} {count:,}"
            for level, count in data["severities"].items()
            if count
        )
        lines.append(f"Alerts: {alerts:,} ({levels})")
        lines.append(
            "Most common: "
            + ", ".join(
                f"{alert_type.replace('_', ' ')} {count:,}"
                for alert_type, count in data["top_types"]
            )
        )

        if data["top_sources"]:
            lines.append(
                "Most alerts from: "
                + ", ".join(f"{ip} ({count:,})" for ip, count in data["top_sources"])
            )
    else:
        lines.append("Alerts: none")

    if data["unseen_alerts"]:
        lines.append(f"Not yet marked as seen: {data['unseen_alerts']:,}")

    lines.append("")
    lines.append(f"Devices: {data['active_devices']:,} active, {new_devices:,} new")

    if data["new_devices"]:
        names = [
            f"{ip} ({hostname})" if hostname else ip
            for ip, hostname in data["new_devices"]
        ]

        if new_devices > len(names):
            names.append(f"and {new_devices - len(names):,} more")

        lines.append("New: " + ", ".join(names))

    lines.append("")
    lines.append(f"Packets: {data['packets']:,}")

    if data["busiest"]:
        lines.append(
            "Busiest devices (packets sent): "
            + ", ".join(f"{ip} ({count:,})" for ip, count in data["busiest"])
        )

    return title, "\n".join(lines)
