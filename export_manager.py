import csv
from collections.abc import Iterable
from datetime import datetime
from io import BytesIO, StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from database import get_connection
from domain_manager import (
    build_domain_filters,
    get_device_label,
    normalize_domain_minutes,
)
from packet_search import build_packet_filters

# CSV dosyasına en fazla kaç paket
# yazılabileceğini belirler.
MAX_CSV_PACKETS = 50000

# CSV dosyasına en fazla kaç güvenlik
# uyarısı yazılabileceğini belirler.
MAX_CSV_ALERTS = 10000

# Alan adı CSV dosyasındaki en fazla satır
# (cihaz ve alan adı çifti) sayısı.
MAX_CSV_DOMAINS = 50000

# Excel ve benzeri programlar bu karakterlerle başlayan
# hücreleri formül olarak çalıştırabilir (CSV injection).
FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def make_csv_safe(value: object) -> object:
    """
    Formül gibi başlayan metin hücrelerinin başına tek
    tırnak ekler; böylece hücre düz metin olarak açılır.
    """

    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value

    return value


def write_safe_row(csv_writer: Any, values: Iterable[object]) -> None:
    """CSV satırını formül enjeksiyonuna karşı korur ve yazar."""

    csv_writer.writerow([make_csv_safe(value) for value in values])


def normalize_export_limit(value: Any, default_value: int, maximum_value: int) -> int:
    """
    Dışa aktarılacak kayıt sayısını kontrol eder.
    """

    try:
        limit = int(value)

    except (TypeError, ValueError):
        limit = default_value

    return max(1, min(limit, maximum_value))


def create_packet_csv(
    source_ip: Any = "",
    destination_ip: Any = "",
    protocol: Any = "",
    port: Any = None,
    start_time: Any = None,
    end_time: Any = None,
    limit: Any = 50000,
) -> dict[str, Any]:
    """
    Seçilen filtrelere uyan paketleri
    CSV dosyası olarak hazırlar.
    """

    export_limit = normalize_export_limit(
        value=limit, default_value=50000, maximum_value=MAX_CSV_PACKETS
    )

    (where_sql, parameters, normalized_filters) = build_packet_filters(
        source_ip=source_ip,
        destination_ip=destination_ip,
        protocol=protocol,
        port=port,
        start_time=start_time,
        end_time=end_time,
    )

    query = f"""
        SELECT
            id,
            captured_at,
            source_ip,
            source_port,
            destination_ip,
            destination_port,
            protocol,
            packet_length

        FROM packets

        {where_sql}

        ORDER BY id DESC

        LIMIT ?
    """

    with get_connection() as connection:
        rows = connection.execute(query, parameters + [export_limit]).fetchall()

    # CSV metninin geçici olarak tutulacağı alan.
    text_buffer = StringIO(newline="")

    csv_writer = csv.writer(text_buffer)

    # CSV sütun başlıkları.
    csv_writer.writerow(
        [
            "ID",
            "Captured At",
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol",
            "Packet Length",
        ]
    )

    # Paketleri CSV dosyasına ekler.
    for row in rows:
        write_safe_row(
            csv_writer,
            [
                row["id"],
                row["captured_at"],
                row["source_ip"],
                row["source_port"],
                row["destination_ip"],
                row["destination_port"],
                row["protocol"],
                row["packet_length"],
            ],
        )

    # UTF-8 BOM, CSV dosyasındaki Türkçe ve
    # özel karakterlerin Excel'de düzgün
    # görünmesini sağlar.
    csv_bytes = text_buffer.getvalue().encode("utf-8-sig")

    file_buffer = BytesIO(csv_bytes)

    file_buffer.seek(0)

    file_name = "netwatch_packets_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv"

    return {
        "buffer": file_buffer,
        "filename": file_name,
        "record_count": len(rows),
        "filters": normalized_filters,
    }


def create_alert_csv(limit: Any = 10000) -> dict[str, Any]:
    """
    Güvenlik uyarılarını CSV dosyası
    olarak hazırlar.
    """

    export_limit = normalize_export_limit(
        value=limit, default_value=10000, maximum_value=MAX_CSV_ALERTS
    )

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                created_at,
                alert_type,
                severity,
                source_ip,
                message

            FROM alerts

            ORDER BY id DESC

            LIMIT ?
            """,
            (export_limit,),
        ).fetchall()

    text_buffer = StringIO(newline="")

    csv_writer = csv.writer(text_buffer)

    csv_writer.writerow(
        ["ID", "Created At", "Alert Type", "Severity", "Source IP", "Message"]
    )

    for row in rows:
        write_safe_row(
            csv_writer,
            [
                row["id"],
                row["created_at"],
                row["alert_type"],
                row["severity"],
                row["source_ip"],
                row["message"],
            ],
        )

    csv_bytes = text_buffer.getvalue().encode("utf-8-sig")

    file_buffer = BytesIO(csv_bytes)

    file_buffer.seek(0)

    file_name = "netwatch_alerts_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv"

    return {
        "buffer": file_buffer,
        "filename": file_name,
        "record_count": len(rows),
    }


def create_domain_csv(minutes: Any = 1440) -> dict[str, Any]:
    """
    Seçilen süredeki alan adı etkinliğini cihaz ve alan
    adı başına bir satır olarak CSV dosyasına hazırlar.
    """

    minutes = normalize_domain_minutes(minutes)
    where_sql, parameters = build_domain_filters(minutes, "", "")

    with get_connection() as connection:
        rows = connection.execute(
            f"""
            SELECT
                domain_visits.device_ip,
                devices.hostname,
                devices.mac_address,
                domain_visits.domain,
                GROUP_CONCAT(DISTINCT domain_visits.source) AS sources,
                SUM(domain_visits.hit_count) AS hits,
                MIN(domain_visits.first_seen) AS first_seen,
                MAX(domain_visits.last_seen) AS last_seen
            FROM domain_visits
            LEFT JOIN devices
                ON devices.ip_address = domain_visits.device_ip
            {where_sql}
            GROUP BY domain_visits.device_ip, domain_visits.domain
            ORDER BY last_seen DESC
            LIMIT ?
            """,
            parameters + [MAX_CSV_DOMAINS],
        ).fetchall()

    text_buffer = StringIO(newline="")

    csv_writer = csv.writer(text_buffer)

    csv_writer.writerow(
        [
            "Device",
            "Device IP",
            "Domain",
            "Sources",
            "Hits",
            "First Seen",
            "Last Seen",
        ]
    )

    for row in rows:
        sources = sorted(set((row["sources"] or "").split(",")) - {""})

        # Cihaz adları ağdan (DHCP, mDNS) gelir; formül
        # gibi başlayan bir ad da düz metin olarak yazılır.
        write_safe_row(
            csv_writer,
            [
                get_device_label(row["device_ip"], row["hostname"], row["mac_address"]),
                row["device_ip"],
                row["domain"],
                " ".join(sources),
                row["hits"],
                row["first_seen"],
                row["last_seen"],
            ],
        )

    csv_bytes = text_buffer.getvalue().encode("utf-8-sig")

    file_buffer = BytesIO(csv_bytes)

    file_buffer.seek(0)

    file_name = "netwatch_domains_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".csv"

    return {
        "buffer": file_buffer,
        "filename": file_name,
        "record_count": len(rows),
        "minutes": minutes,
    }


def create_pcap_export(packets: list[Any]) -> dict[str, Any] | None:
    """
    Bellekte tutulan ham ağ paketlerini
    PCAP dosyasına dönüştürür.
    """

    if not packets:
        return None

    try:
        from scapy.utils import wrpcap

    except ImportError:
        return None

    # Scapy paketleri bir dosyaya yazar. Dosya sistemin geçici
    # klasöründe oluşturulur ve okunduktan sonra silinir; proje
    # klasöründe dosya bırakılmaz.
    with TemporaryDirectory(prefix="netwatch-") as temporary_directory:
        temporary_file = Path(temporary_directory) / "capture.pcap"

        wrpcap(str(temporary_file), packets)

        pcap_bytes = temporary_file.read_bytes()

    file_buffer = BytesIO(pcap_bytes)

    file_buffer.seek(0)

    file_name = "netwatch_capture_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".pcap"

    return {
        "buffer": file_buffer,
        "filename": file_name,
        "record_count": len(packets),
    }


def get_export_information() -> dict[str, Any]:
    """
    Dışa aktarma sayfasında gösterilecek
    veritabanı kayıt sayılarını döndürür.
    """

    with get_connection() as connection:
        packet_result = connection.execute(
            """
            SELECT COUNT(*) AS record_count
            FROM packets
            """
        ).fetchone()

        alert_result = connection.execute(
            """
            SELECT COUNT(*) AS record_count
            FROM alerts
            """
        ).fetchone()

    return {
        "saved_packets": packet_result["record_count"],
        "saved_alerts": alert_result["record_count"],
        "maximum_packet_csv": MAX_CSV_PACKETS,
        "maximum_alert_csv": MAX_CSV_ALERTS,
        "maximum_domain_csv": MAX_CSV_DOMAINS,
    }
