from collections.abc import Collection, Iterable
from datetime import datetime
from typing import Any

from database import get_connection

# Uyarılar sayfasında seçilebilen zaman aralıkları (dakika).
ALLOWED_RANGES = {60, 1440, 10080, 43200}
DEFAULT_MINUTES = 1440

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# all: hepsi, new: görülmemiş, seen: görülmüş
STATUSES = ("all", "new", "seen")

# Tek istekte "görüldü" yapılabilecek en fazla uyarı.
MAX_ACKNOWLEDGE_IDS = 500


def normalize_alert_minutes(minutes: Any) -> int:
    """Zaman aralığını izin verilen değerlerden birine çevirir."""

    try:
        minutes = int(minutes)

    except (TypeError, ValueError):
        return DEFAULT_MINUTES

    if minutes not in ALLOWED_RANGES:
        return DEFAULT_MINUTES

    return minutes


def normalize_choice(
    value: Any, choices: Collection[str], default_value: str = ""
) -> str:
    """Değer listede yoksa varsayılan değeri döndürür."""

    if value is None:
        return default_value

    value = str(value).strip()

    if value.upper() in choices:
        return value.upper()

    if value.lower() in choices:
        return value.lower()

    return default_value


def normalize_limit(value: Any, default_value: int = 200) -> int:
    """Gösterilecek uyarı sayısını 10 ile 500 arasında tutar."""

    try:
        limit = int(value)

    except (TypeError, ValueError):
        limit = default_value

    return max(10, min(limit, 500))


def build_alert_filters(
    minutes: int,
    severity: str = "",
    alert_type: str = "",
    status: str = "all",
    search: str = "",
) -> tuple[str, list[Any]]:
    """Uyarı filtreleri için WHERE metnini ve parametreleri hazırlar."""

    conditions = ["created_at >= datetime('now', 'localtime', ?)"]
    parameters = [f"-{minutes} minutes"]

    if severity:
        conditions.append("severity = ?")
        parameters.append(severity)

    if alert_type:
        conditions.append("alert_type = ?")
        parameters.append(alert_type)

    if status == "new":
        conditions.append("acknowledged = 0")

    elif status == "seen":
        conditions.append("acknowledged = 1")

    if search:
        conditions.append(
            "(LOWER(COALESCE(source_ip, '')) LIKE ? ESCAPE '\\' "
            "OR LOWER(message) LIKE ? ESCAPE '\\')"
        )

        pattern = (
            "%"
            + search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            + "%"
        )

        parameters.extend([pattern, pattern])

    return "WHERE " + " AND ".join(conditions), parameters


def get_alerts_data(
    minutes: Any = DEFAULT_MINUTES,
    severity: Any = "",
    alert_type: Any = "",
    status: Any = "all",
    search: Any = "",
    limit: Any = 200,
) -> dict[str, Any]:
    """
    Uyarılar sayfası için özet sayıları, uyarı listesini
    ve filtre seçeneklerini döndürür.
    """

    minutes = normalize_alert_minutes(minutes)
    severity = normalize_choice(severity, SEVERITIES)
    status = normalize_choice(status, STATUSES, "all")
    alert_type = str(alert_type or "").strip().upper()[:50]
    search = str(search or "").strip().lower()[:100]
    limit = normalize_limit(limit)

    where_sql, parameters = build_alert_filters(
        minutes, severity, alert_type, status, search
    )

    # Özet kartları yalnızca zaman aralığına göre hesaplanır;
    # böylece filtre değişse de genel durum görünür.
    summary_where, summary_parameters = build_alert_filters(minutes)

    with get_connection() as connection:
        summary_row = connection.execute(
            f"""
            SELECT
                COUNT(*) AS total_alerts,
                COALESCE(SUM(acknowledged = 0), 0) AS new_alerts,
                COALESCE(SUM(severity IN ('HIGH', 'CRITICAL')), 0)
                    AS high_alerts,
                COUNT(DISTINCT source_ip) AS sources
            FROM alerts
            {summary_where}
            """,
            summary_parameters,
        ).fetchone()

        alert_rows = connection.execute(
            f"""
            SELECT
                id,
                alert_type,
                severity,
                message,
                source_ip,
                created_at,
                acknowledged
            FROM alerts
            {where_sql}
            ORDER BY created_at DESC, id DESC
            LIMIT ?
            """,
            [*parameters, limit],
        ).fetchall()

        matching_count = connection.execute(
            f"SELECT COUNT(*) FROM alerts {where_sql}",
            parameters,
        ).fetchone()[0]

        type_rows = connection.execute(
            "SELECT DISTINCT alert_type FROM alerts ORDER BY alert_type"
        ).fetchall()

    alerts = []

    for row in alert_rows:
        alert = dict(row)
        alert["acknowledged"] = bool(alert["acknowledged"])
        alerts.append(alert)

    return {
        "summary": dict(summary_row),
        "alerts": alerts,
        "matching_count": matching_count,
        "alert_types": [row["alert_type"] for row in type_rows],
        "filters": {
            "minutes": minutes,
            "severity": severity,
            "alert_type": alert_type,
            "status": status,
            "search": search,
            "limit": limit,
        },
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def get_new_alert_count() -> int:
    """Henüz görülmemiş uyarı sayısını döndürür."""

    with get_connection() as connection:
        return connection.execute(
            "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
        ).fetchone()[0]


def acknowledge_alerts(
    alert_ids: Iterable[Any] | None = None, acknowledge_all: bool = False
) -> int:
    """
    Seçilen uyarıları veya görülmemiş bütün uyarıları
    "görüldü" olarak işaretler. İşaretlenen sayıyı döndürür.
    """

    if acknowledge_all:
        with get_connection() as connection:
            cursor = connection.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0"
            )

            return cursor.rowcount

    clean_ids = []

    for alert_id in alert_ids or []:
        # bool da int sayıldığı için ayrıca elenir.
        if isinstance(alert_id, bool):
            continue

        try:
            alert_id = int(alert_id)

        except (TypeError, ValueError):
            continue

        if alert_id > 0:
            clean_ids.append(alert_id)

    clean_ids = sorted(set(clean_ids))[:MAX_ACKNOWLEDGE_IDS]

    if not clean_ids:
        return 0

    placeholders = ", ".join("?" for _ in clean_ids)

    with get_connection() as connection:
        cursor = connection.execute(
            f"""
            UPDATE alerts
            SET acknowledged = 1
            WHERE acknowledged = 0 AND id IN ({placeholders})
            """,
            clean_ids,
        )

        return cursor.rowcount
