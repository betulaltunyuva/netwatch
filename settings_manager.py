import os

from database import get_connection
from detector import ThreatDetector, threat_detector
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
    "ARP_SPOOF_WINDOW": (10, 86400, "seconds", "ARP spoofing time window"),
    "ALERT_COOLDOWN": (1, 3600, "seconds", "Minimum time between repeated alerts"),
}

# Otomatik temizlik ayarı. 0, otomatik temizliği kapatır.
RETENTION_SETTING = "RETENTION_DAYS"
RETENTION_LIMITS = (0, 365)
DEFAULT_RETENTION_DAYS = 30

# Veritabanında ayar adlarının önüne eklenir.
KEY_PREFIX = "netwatch."


def read_saved_settings():
    """Kaydedilmiş ayarları {ad: değer} olarak döndürür."""

    with get_connection() as connection:
        rows = connection.execute(
            "SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE ?",
            (KEY_PREFIX + "%",),
        ).fetchall()

    saved = {}

    for row in rows:
        try:
            saved[row["setting_key"][len(KEY_PREFIX) :]] = int(row["setting_value"])

        except (TypeError, ValueError):
            continue

    return saved


def environment_retention_days():
    """NETWATCH_RETENTION_DAYS değerini okur; geçersizse varsayılanı döndürür."""

    try:
        days = int(os.environ.get("NETWATCH_RETENTION_DAYS", DEFAULT_RETENTION_DAYS))

    except (TypeError, ValueError):
        return DEFAULT_RETENTION_DAYS

    return max(RETENTION_LIMITS[0], min(days, RETENTION_LIMITS[1]))


def get_retention_days():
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


def apply_saved_detector_settings(detector=threat_detector):
    """Kaydedilmiş eşikleri çalışan dedektöre uygular."""

    for name, value in read_saved_settings().items():
        if name not in DETECTOR_SETTINGS:
            continue

        minimum, maximum = DETECTOR_SETTINGS[name][:2]

        if minimum <= value <= maximum:
            setattr(detector, name, value)


def describe_source(name, saved):
    """Değerin nereden geldiğini döndürür."""

    if name in saved:
        return "saved"

    if os.environ.get(f"NETWATCH_{name}") is not None:
        return "environment"

    return "default"


def get_settings_data(detector=threat_detector):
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
    }


def validate_settings(values):
    """
    Gelen ayarları doğrular. (temiz değerler, hatalar)
    döndürür; bilinmeyen ayarlar yok sayılmaz, hata sayılır.
    """

    limits = {name: rule[:2] for name, rule in DETECTOR_SETTINGS.items()}
    limits[RETENTION_SETTING] = RETENTION_LIMITS

    clean = {}
    errors = {}

    if not isinstance(values, dict):
        return clean, {"_": "Settings must be a JSON object."}

    for name, raw_value in values.items():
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


def save_settings(values, detector=threat_detector):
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
            [(KEY_PREFIX + name, str(value)) for name, value in clean.items()],
        )

    for name, value in clean.items():
        if name in DETECTOR_SETTINGS:
            setattr(detector, name, value)

    return {"saved": True, "errors": {}}


def reset_settings(detector=threat_detector):
    """Kaydedilmiş bütün ayarları siler ve varsayılanlara döner."""

    with get_connection() as connection:
        connection.execute(
            "DELETE FROM settings WHERE setting_key LIKE ?",
            (KEY_PREFIX + "%",),
        )

    detector.reset_settings()
