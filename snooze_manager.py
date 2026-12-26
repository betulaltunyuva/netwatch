"""
Uyarı susturma.

Bilinen bir yanlış alarm (ör. gece yedeklemesi sırasında
"yüksek trafik") bir süre susturulabilir. Susturulan uyarılar
yine kaydedilir ve Uyarılar sayfasında görünür; ancak masaüstü,
e-posta ve telefon bildirimi gönderilmez ve "görüldü" olarak
kaydedildikleri için menüdeki sayaç artmaz.

Bir susturma bir cihaza, bir uyarı türüne veya ikisine birden
uygulanır ve süresi dolunca kendiliğinden biter.
"""

import ipaddress
import re
import sqlite3
from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from database import get_connection

# Seçilebilen süreler (dakika): 1 saat, 8 saat, 1 gün, 7 gün.
SNOOZE_MINUTES = (60, 480, 1440, 10080)

# Etkin susturma sınırı; liste okunabilir kalsın.
MAX_ACTIVE_SNOOZES = 100

ALERT_TYPE_PATTERN = re.compile(r"^[A-Z][A-Z0-9_]{0,49}$")

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"


class SnoozeError(ValueError):
    """Geçersiz susturma isteği; mesaj kullanıcıya gösterilir."""


def format_time(moment: datetime) -> str:
    # Uyarıların created_at sütunuyla aynı biçim (yerel saat).
    return moment.strftime(TIME_FORMAT)


def clean_source_ip(value: Any) -> str | None:
    if value in (None, ""):
        return None

    try:
        return str(ipaddress.ip_address(str(value).strip()))

    except ValueError as error:
        raise SnoozeError("The source IP address is not valid.") from error


def clean_alert_type(value: Any) -> str | None:
    if value in (None, ""):
        return None

    alert_type = str(value).strip().upper()

    if not ALERT_TYPE_PATTERN.fullmatch(alert_type):
        raise SnoozeError("The alert type is not valid.")

    return alert_type


def clean_minutes(value: Any) -> int:
    # bool da int sayıldığı için ayrıca elenir.
    if isinstance(value, bool):
        raise SnoozeError("Choose a snooze length.")

    try:
        minutes = int(value)

    except (TypeError, ValueError) as error:
        raise SnoozeError("Choose a snooze length.") from error

    if minutes not in SNOOZE_MINUTES:
        raise SnoozeError("Snooze for 1 hour, 8 hours, 1 day or 7 days.")

    return minutes


def delete_expired(connection: sqlite3.Connection, now: datetime) -> None:
    connection.execute("DELETE FROM alert_snoozes WHERE until <= ?", [format_time(now)])


def snooze_matches(snooze: dict[str, Any], alert: dict[str, Any]) -> bool:
    """Susturma bu uyarıya uygulanıyor mu? Boş alan "hepsi" demektir."""

    return (
        snooze["source_ip"] is None or snooze["source_ip"] == alert.get("source_ip")
    ) and (
        snooze["alert_type"] is None or snooze["alert_type"] == alert.get("alert_type")
    )


def match_condition(snooze: dict[str, Any]) -> tuple[str, list[Any]]:
    """Susturmaya uyan uyarılar için SQL koşulu."""

    conditions = []
    parameters: list[Any] = []

    for column in ("source_ip", "alert_type"):
        if snooze[column] is not None:
            conditions.append(f"{column} = ?")
            parameters.append(snooze[column])

    return " AND ".join(conditions), parameters


def get_active_snoozes(now: datetime | None = None) -> list[dict[str, Any]]:
    """Süresi dolmamış susturmalar, en erken biteni önce."""

    now = now or datetime.now()

    with get_connection() as connection:
        delete_expired(connection, now)

        rows = connection.execute(
            """
            SELECT id, source_ip, alert_type, until, created_at
            FROM alert_snoozes
            ORDER BY until, id
            """
        ).fetchall()

    return [dict(row) for row in rows]


def create_snooze(
    source_ip: Any = None,
    alert_type: Any = None,
    minutes: Any = 60,
    now: datetime | None = None,
) -> dict[str, Any]:
    """
    Susturma ekler ve ona uyan görülmemiş uyarıları "görüldü"
    olarak işaretler. Aynı kapsamda bir susturma varsa yenisi
    onun yerini alır.
    """

    snooze: dict[str, Any] = {
        "source_ip": clean_source_ip(source_ip),
        "alert_type": clean_alert_type(alert_type),
    }

    if snooze["source_ip"] is None and snooze["alert_type"] is None:
        raise SnoozeError("Choose a device, an alert type or both to snooze.")

    minutes = clean_minutes(minutes)
    now = now or datetime.now()

    snooze["until"] = format_time(now + timedelta(minutes=minutes))
    snooze["created_at"] = format_time(now)

    condition, parameters = match_condition(snooze)

    with get_connection() as connection:
        delete_expired(connection, now)

        connection.execute(
            """
            DELETE FROM alert_snoozes
            WHERE source_ip IS ? AND alert_type IS ?
            """,
            [snooze["source_ip"], snooze["alert_type"]],
        )

        active = connection.execute("SELECT COUNT(*) FROM alert_snoozes").fetchone()[0]

        if active >= MAX_ACTIVE_SNOOZES:
            raise SnoozeError(
                f"At most {MAX_ACTIVE_SNOOZES} snoozes can be active; end some first."
            )

        cursor = connection.execute(
            """
            INSERT INTO alert_snoozes (source_ip, alert_type, until, created_at)
            VALUES (?, ?, ?, ?)
            """,
            [
                snooze["source_ip"],
                snooze["alert_type"],
                snooze["until"],
                snooze["created_at"],
            ],
        )
        snooze["id"] = cursor.lastrowid

        snooze["acknowledged"] = connection.execute(
            f"UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0 AND {condition}",
            parameters,
        ).rowcount

    return snooze


def end_snooze(snooze_id: Any) -> bool:
    """Susturmayı hemen bitirir. Bulunduysa True."""

    if isinstance(snooze_id, bool):
        return False

    try:
        snooze_id = int(snooze_id)

    except (TypeError, ValueError):
        return False

    with get_connection() as connection:
        return (
            connection.execute(
                "DELETE FROM alert_snoozes WHERE id = ?", [snooze_id]
            ).rowcount
            > 0
        )


def split_snoozed(
    alerts: Iterable[dict[str, Any]], now: datetime | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """
    Yeni uyarıları (bildirilecek, susturulmuş) diye ayırır ve
    susturulmuş olanları "görüldü" olarak işaretler.
    """

    alerts = list(alerts)

    if not alerts:
        return [], []

    snoozes = get_active_snoozes(now)

    if not snoozes:
        return alerts, []

    shown = []
    snoozed = []

    for alert in alerts:
        if any(snooze_matches(snooze, alert) for snooze in snoozes):
            snoozed.append(alert)
        else:
            shown.append(alert)

    if snoozed:
        ids = [alert["id"] for alert in snoozed]
        placeholders = ", ".join("?" for _ in ids)

        with get_connection() as connection:
            connection.execute(
                f"UPDATE alerts SET acknowledged = 1 WHERE id IN ({placeholders})",
                ids,
            )

    return shown, snoozed
