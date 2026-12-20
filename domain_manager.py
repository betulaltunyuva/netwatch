from collections.abc import Iterable
from datetime import datetime, timedelta
from typing import Any

from database import get_connection
from device_identity import describe_vendor, get_this_computer

ALLOWED_RANGES = {
    60,
    1440,
    10080,
    43200,
}

DEFAULT_MINUTES = 1440


def normalize_domain_minutes(minutes: Any) -> int:
    """
    Zaman aralığını izin verilen değerlerden
    biriyle sınırlar (1 saat, 1 gün, 7 gün, 30 gün).
    """

    try:
        minutes = int(minutes)

    except (TypeError, ValueError):
        return DEFAULT_MINUTES

    if minutes in ALLOWED_RANGES:
        return minutes

    return DEFAULT_MINUTES


def normalize_text_filter(value: Any, maximum_length: int) -> str:
    """Arama metnini temizler ve kısaltır."""

    if value is None:
        return ""

    return str(value).strip().lower()[:maximum_length]


def normalize_limit(value: Any, default_value: int = 100) -> int:
    """Gösterilecek satır sayısını 10 ile 500 arasında tutar."""

    try:
        limit = int(value)

    except (TypeError, ValueError):
        limit = default_value

    return max(10, min(limit, 500))


def get_period_start(seen_at: str) -> str:
    """
    Görülme zamanının ait olduğu saati döndürür.

    Örnek: 2026-12-17 14:37:12 -> 2026-12-17 14:00:00
    """

    return seen_at[:13] + ":00:00"


def save_domain_visits(visits: Iterable[dict[str, Any]]) -> None:
    """
    Alan adı ziyaretlerini toplu olarak kaydeder.

    Aynı cihaz, alan adı ve saat için mevcut satırın
    sayacı artırılır.
    """

    if not visits:
        return

    with get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO domain_visits (
                device_ip,
                domain,
                source,
                period_start,
                first_seen,
                last_seen,
                hit_count
            )
            VALUES (
                :device_ip,
                :domain,
                :source,
                :period_start,
                :first_seen,
                :last_seen,
                :hit_count
            )

            ON CONFLICT(device_ip, domain, period_start)
            DO UPDATE SET
                hit_count = hit_count + excluded.hit_count,
                last_seen = MAX(last_seen, excluded.last_seen),
                source = excluded.source
            """,
            visits,
        )


def build_domain_filters(
    minutes: int, device_ip: str, search: str
) -> tuple[str, list[Any]]:
    """
    Alan adı sorguları için güvenli SQL koşulları oluşturur.
    """

    start_time = (datetime.now() - timedelta(minutes=minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    conditions = ["domain_visits.last_seen >= ?"]
    parameters = [start_time]

    if device_ip:
        conditions.append("domain_visits.device_ip = ?")
        parameters.append(device_ip)

    if search:
        conditions.append("domain_visits.domain LIKE ?")
        parameters.append(f"%{search}%")

    return ("WHERE " + " AND ".join(conditions), parameters)


def get_device_label(
    device_ip: str, hostname: str | None, mac_address: str | None
) -> str:
    """
    Cihaz için okunabilir bir ad oluşturur.
    """

    this_computer = get_this_computer()

    if device_ip in this_computer["addresses"]:
        return (
            hostname or this_computer["hostname"] or "This computer"
        ) + " (this computer)"

    if hostname:
        return hostname

    vendor = describe_vendor(mac_address)

    if vendor:
        return f"{vendor} device"

    return device_ip


def get_domains_data(
    minutes: Any = DEFAULT_MINUTES,
    device_ip: Any = "",
    search: Any = "",
    limit: Any = 100,
) -> dict[str, Any]:
    """
    Alan adları sayfası için özet, en çok ziyaret edilen
    alan adları ve cihaz bazlı etkinliği döndürür.
    """

    minutes = normalize_domain_minutes(minutes)
    device_ip = normalize_text_filter(device_ip, 45)
    search = normalize_text_filter(search, 253)
    limit = normalize_limit(limit)

    where_sql, parameters = build_domain_filters(minutes, device_ip, search)

    with get_connection() as connection:
        summary_row = connection.execute(
            f"""
            SELECT
                COUNT(DISTINCT domain) AS unique_domains,
                COUNT(DISTINCT device_ip) AS active_devices,
                COALESCE(SUM(hit_count), 0) AS total_hits
            FROM domain_visits
            {where_sql}
            """,
            parameters,
        ).fetchone()

        domain_rows = connection.execute(
            f"""
            SELECT
                domain,
                SUM(hit_count) AS hits,
                COUNT(DISTINCT device_ip) AS devices,
                GROUP_CONCAT(DISTINCT source) AS sources,
                MAX(last_seen) AS last_seen
            FROM domain_visits
            {where_sql}
            GROUP BY domain
            ORDER BY hits DESC, last_seen DESC
            LIMIT ?
            """,
            parameters + [limit],
        ).fetchall()

        activity_rows = connection.execute(
            f"""
            SELECT
                domain_visits.device_ip,
                devices.hostname,
                devices.mac_address,
                domain_visits.domain,
                SUM(domain_visits.hit_count) AS hits,
                GROUP_CONCAT(DISTINCT domain_visits.source) AS sources,
                MAX(domain_visits.last_seen) AS last_seen
            FROM domain_visits
            LEFT JOIN devices
                ON devices.ip_address = domain_visits.device_ip
            {where_sql}
            GROUP BY domain_visits.device_ip, domain_visits.domain
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            parameters + [limit],
        ).fetchall()

        # Cihaz filtresi için, filtre uygulanmadan
        # aralıktaki bütün cihazlar listelenir.
        device_where_sql, device_parameters = build_domain_filters(minutes, "", "")

        device_rows = connection.execute(
            f"""
            SELECT
                domain_visits.device_ip,
                devices.hostname,
                devices.mac_address,
                SUM(domain_visits.hit_count) AS hits
            FROM domain_visits
            LEFT JOIN devices
                ON devices.ip_address = domain_visits.device_ip
            {device_where_sql}
            GROUP BY domain_visits.device_ip
            ORDER BY hits DESC
            """,
            device_parameters,
        ).fetchall()

    def format_sources(value: str | None) -> list[str]:
        return sorted(set((value or "").split(","))) if value else []

    return {
        "minutes": minutes,
        "filters": {
            "device_ip": device_ip,
            "search": search,
        },
        "summary": dict(summary_row),
        "domains": [
            {
                "domain": row["domain"],
                "hits": row["hits"],
                "devices": row["devices"],
                "sources": format_sources(row["sources"]),
                "last_seen": row["last_seen"],
            }
            for row in domain_rows
        ],
        "activity": [
            {
                "device_ip": row["device_ip"],
                "device_name": get_device_label(
                    row["device_ip"], row["hostname"], row["mac_address"]
                ),
                "domain": row["domain"],
                "hits": row["hits"],
                "sources": format_sources(row["sources"]),
                "last_seen": row["last_seen"],
            }
            for row in activity_rows
        ],
        "devices": [
            {
                "device_ip": row["device_ip"],
                "device_name": get_device_label(
                    row["device_ip"], row["hostname"], row["mac_address"]
                ),
                "hits": row["hits"],
            }
            for row in device_rows
        ],
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def get_top_domains_by_device(
    minutes: int = 1440, per_device: int = 3
) -> dict[str, list[str]]:
    """
    Her cihazın en çok bağlandığı alan adlarını döndürür.

    Sonuç: {cihaz_ip: [alan_adı, ...]}
    """

    start_time = (datetime.now() - timedelta(minutes=minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT device_ip, domain
            FROM (
                SELECT
                    device_ip,
                    domain,
                    ROW_NUMBER() OVER (
                        PARTITION BY device_ip
                        ORDER BY SUM(hit_count) DESC, domain
                    ) AS domain_rank
                FROM domain_visits
                WHERE last_seen >= ?
                GROUP BY device_ip, domain
            )
            WHERE domain_rank <= ?
            ORDER BY device_ip, domain_rank
            """,
            (start_time, per_device),
        ).fetchall()

    top_domains: dict[str, list[str]] = {}

    for row in rows:
        top_domains.setdefault(row["device_ip"], []).append(row["domain"])

    return top_domains
