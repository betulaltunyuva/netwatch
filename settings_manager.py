import os
from collections.abc import Mapping
from typing import Any

from database import get_connection
from detector import (
    ThreatDetector,
    format_trusted_devices,
    ip_sort_key,
    parse_trusted_devices,
)
from logger import get_logger

logger = get_logger(__name__)


# Ayarlar sayfasında gösterilen tespit eşikleri.
# ad: (en küçük, en büyük, birim, açıklama)
DETECTOR_SETTINGS = {
    "PORT_SCAN_WINDOW": (1, 3600, "seconds", "Port scan time window"),
    "PORT_SCAN_PORT_LIMIT": (2, 65535, "ports", "Different TCP ports for a port scan"),
    "UDP_SCAN_WINDOW": (1, 3600, "seconds", "UDP scan time window"),
    "UDP_SCAN_PORT_LIMIT": (2, 1023, "ports", "Different UDP service ports for a scan"),
    "SYN_FLOOD_WINDOW": (1, 3600, "seconds", "SYN flood time window"),
    "SYN_FLOOD_PACKET_LIMIT": (2, 1000000, "packets", "SYN packets for a SYN flood"),
    "ICMP_FLOOD_WINDOW": (1, 3600, "seconds", "ICMP flood time window"),
    "ICMP_FLOOD_PACKET_LIMIT": (2, 1000000, "packets", "ICMP packets for a flood"),
    "DNS_TRAFFIC_WINDOW": (1, 3600, "seconds", "DNS traffic time window"),
    "DNS_PACKET_LIMIT": (2, 1000000, "packets", "DNS packets for high DNS traffic"),
    "SWEEP_WINDOW": (1, 3600, "seconds", "Network sweep time window"),
    "SWEEP_HOST_LIMIT": (2, 65535, "devices", "Different local devices for a sweep"),
    "SLOW_SCAN_WINDOW": (60, 86400, "seconds", "Slow port scan time window"),
    "SLOW_SCAN_PORT_LIMIT": (
        2,
        65535,
        "ports",
        "Different TCP ports for a slow port scan",
    ),
    "SLOW_SWEEP_WINDOW": (60, 86400, "seconds", "Slow network sweep time window"),
    "SLOW_SWEEP_HOST_LIMIT": (
        2,
        65535,
        "addresses",
        "Unanswered local addresses for a slow sweep",
    ),
    "ANOMALY_LEARNING_MINUTES": (
        10,
        10080,
        "minutes",
        "Learning time for unusual traffic",
    ),
    "ANOMALY_MULTIPLIER": (
        2,
        1000,
        "× usual",
        "Unusual traffic: times the usual amount",
    ),
    "ANOMALY_MIN_PACKETS": (
        10,
        1000000,
        "packets",
        "Unusual traffic: packets in a minute",
    ),
    "ARP_SPOOF_WINDOW": (10, 86400, "seconds", "ARP spoofing time window"),
    "ALERT_COOLDOWN": (1, 3600, "seconds", "Minimum time between repeated alerts"),
}

# Otomatik temizlik ayarı. 0, otomatik temizliği kapatır.
RETENTION_SETTING = "RETENTION_DAYS"
RETENTION_LIMITS = (0, 365)
DEFAULT_RETENTION_DAYS = 30

# Güvenilir cihazlar (ör. Pi-hole gibi DNS sunucusu): trafik
# miktarına ve taramaya dayalı kurallar bunlar için uyarmaz.
TRUSTED_IPS_SETTING = "TRUSTED_IPS"
MAX_TRUSTED_IPS = 50

# Veritabanında ayar adlarının önüne eklenir.
KEY_PREFIX = "netwatch."


def read_saved_settings() -> dict[str, Any]:
    """Kaydedilmiş ayarları {ad: değer} olarak döndürür."""

    with get_connection() as connection:
        rows = connection.execute(
            "SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE ?",
            (KEY_PREFIX + "%",),
        ).fetchall()

    saved = {}

    for row in rows:
        name = row["setting_key"][len(KEY_PREFIX) :]

        if name == TRUSTED_IPS_SETTING:
            continue

        try:
            saved[name] = int(row["setting_value"])

        except (TypeError, ValueError):
            continue

    return saved


def parse_trusted_ips(value: Any) -> tuple[dict[str, frozenset[str]], str | None]:
    """
    Güvenilir cihaz listesini doğrular: her adresin ardından isteğe
    bağlı kural grupları (ör. "192.168.1.2 dns"). Liste veya virgül,
    boşluk ya da satırla ayrılmış metin kabul eder.

    ({adres: muaf gruplar}, hata mesajı veya None) döndürür.
    """

    devices, error = parse_trusted_devices(value)

    if error:
        return {}, error

    if len(devices) > MAX_TRUSTED_IPS:
        return {}, f"At most {MAX_TRUSTED_IPS} addresses can be trusted."

    return devices, None


def read_trusted_devices() -> dict[str, frozenset[str]]:
    """Kaydedilmiş güvenilir cihazları {adres: muaf gruplar} olarak döndürür."""

    with get_connection() as connection:
        row = connection.execute(
            "SELECT setting_value FROM settings WHERE setting_key = ?",
            (KEY_PREFIX + TRUSTED_IPS_SETTING,),
        ).fetchone()

    if row is None:
        return {}

    devices, error = parse_trusted_ips(row["setting_value"] or "")

    return {} if error else devices


def read_trusted_ips() -> list[str]:
    """Kaydedilmiş güvenilir adresler (kural gruplarına bakılmadan)."""

    return sorted(read_trusted_devices(), key=ip_sort_key)


def environment_retention_days() -> int:
    """NETWATCH_RETENTION_DAYS değerini okur; geçersizse varsayılanı döndürür."""

    try:
        days = int(os.environ.get("NETWATCH_RETENTION_DAYS", DEFAULT_RETENTION_DAYS))

    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS

    return max(RETENTION_LIMITS[0], min(days, RETENTION_LIMITS[1]))


def get_retention_days() -> int:
    """
    Geçerli saklama süresini döndürür: önce ayarlar
    sayfasında kaydedilen, yoksa ortam değişkeni.
    """

    try:
        saved = read_saved_settings().get(RETENTION_SETTING)

    except Exception:
        logger.exception("Retention setting could not be read")
        saved = None

    if saved is not None and RETENTION_LIMITS[0] <= saved <= RETENTION_LIMITS[1]:
        return saved

    return environment_retention_days()


def apply_saved_detector_settings(detector: ThreatDetector) -> None:
    """Kaydedilmiş eşikleri çalışan dedektöre uygular."""

    for name, value in read_saved_settings().items():
        if name not in DETECTOR_SETTINGS:
            continue

        minimum, maximum = DETECTOR_SETTINGS[name][:2]

        if minimum <= value <= maximum:
            setattr(detector, name, value)

    detector.trusted_devices = read_trusted_devices()


def describe_source(name: str, saved: Mapping[str, Any]) -> str:
    """Değerin nereden geldiğini döndürür."""

    if name in saved:
        return "saved"

    if os.environ.get(f"NETWATCH_{name}") is not None:
        return "environment"

    return "default"


def get_settings_data(detector: ThreatDetector) -> dict[str, Any]:
    """Ayarlar sayfası için alanları ve geçerli değerleri döndürür."""

    saved = read_saved_settings()

    detector_fields = []

    for name, (minimum, maximum, unit, label) in DETECTOR_SETTINGS.items():
        detector_fields.append(
            {
                "name": name,
                "label": label,
                "unit": unit,
                "minimum": minimum,
                "maximum": maximum,
                "value": getattr(detector, name),
                "default": getattr(ThreatDetector, name),
                "source": describe_source(name, saved),
            }
        )

    return {
        "detector": detector_fields,
        "retention": {
            "name": RETENTION_SETTING,
            "label": "Keep records for",
            "unit": "days",
            "minimum": RETENTION_LIMITS[0],
            "maximum": RETENTION_LIMITS[1],
            "value": get_retention_days(),
            "default": DEFAULT_RETENTION_DAYS,
            "source": describe_source(RETENTION_SETTING, saved),
        },
        "trusted_ips": {
            "name": TRUSTED_IPS_SETTING,
            "label": "Trusted devices",
            "value": detector.trusted_entries(),
            "maximum": MAX_TRUSTED_IPS,
        },
    }


def validate_settings(values: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """
    Gelen ayarları doğrular. (temiz değerler, hatalar)
    döndürür; bilinmeyen ayarlar yok sayılmaz, hata sayılır.
    """

    limits = {name: rule[:2] for name, rule in DETECTOR_SETTINGS.items()}
    limits[RETENTION_SETTING] = RETENTION_LIMITS

    clean: dict[str, Any] = {}
    errors: dict[str, str] = {}

    if not isinstance(values, dict):
        return clean, {"_": "Settings must be a JSON object."}

    for name, raw_value in values.items():
        if name == TRUSTED_IPS_SETTING:
            devices, error = parse_trusted_ips(raw_value)

            if error:
                errors[name] = error
            else:
                clean[name] = devices

            continue

        if name not in limits:
            errors[name] = "Unknown setting."
            continue

        # bool da int sayıldığı için ayrıca reddedilir.
        if isinstance(raw_value, bool):
            errors[name] = "Must be a whole number."
            continue

        try:
            value = int(str(raw_value).strip())

        except (TypeError, ValueError):
            errors[name] = "Must be a whole number."
            continue

        minimum, maximum = limits[name]

        if not minimum <= value <= maximum:
            errors[name] = f"Must be between {minimum} and {maximum}."
            continue

        clean[name] = value

    return clean, errors


def save_settings(values: Any, detector: ThreatDetector) -> dict[str, Any]:
    """
    Ayarları doğrular, kaydeder ve dedektöre hemen uygular.
    Hata varsa hiçbir ayar kaydedilmez.
    """

    clean, errors = validate_settings(values)

    if errors:
        return {"saved": False, "errors": errors}

    with get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO settings (setting_key, setting_value)
            VALUES (?, ?)
            ON CONFLICT(setting_key)
            DO UPDATE SET setting_value = excluded.setting_value
            """,
            [
                (KEY_PREFIX + name, format_setting_value(value))
                for name, value in clean.items()
            ],
        )

    for name, value in clean.items():
        if name in DETECTOR_SETTINGS:
            setattr(detector, name, value)

        elif name == TRUSTED_IPS_SETTING:
            detector.trusted_devices = dict(value)

    return {"saved": True, "errors": {}}


def format_setting_value(value: object) -> str:
    """Ayar değerini veritabanında saklanacak metne çevirir."""

    if isinstance(value, dict):
        # "192.168.1.2 dns,192.168.1.5": eski "a,b" biçimiyle uyumlu.
        return ",".join(format_trusted_devices(value))

    return str(value)


def reset_settings(detector: ThreatDetector) -> None:
    """Kaydedilmiş bütün ayarları siler ve varsayılanlara döner."""

    with get_connection() as connection:
        connection.execute(
            "DELETE FROM settings WHERE setting_key LIKE ?",
            (KEY_PREFIX + "%",),
        )

    detector.reset_settings()
    detector.trusted_devices = {}
