from datetime import datetime
from ipaddress import ip_address

from database import get_connection
from device_identity import (
    describe_vendor,
    get_this_computer,
    is_randomized_mac,
)
from domain_manager import (
    get_device_label,
    get_top_domains_by_device
)


# Bir cihazın kaç saniye boyunca
# çevrimiçi kabul edileceğini belirler.
ONLINE_TIMEOUT_SECONDS = 120


def is_local_ip(ip_value):
    """
    IP adresinin yerel ve özel ağ adresi
    olup olmadığını kontrol eder.
    """

    try:
        parsed_ip = ip_address(
            str(ip_value).strip()
        )

    except ValueError:
        return False

    return (
        parsed_ip.version == 4
        and parsed_ip.is_private
        and not parsed_ip.is_loopback
        and not parsed_ip.is_multicast
        and not parsed_ip.is_unspecified
    )


def normalize_mac_address(mac_address):
    """
    MAC adresini standart biçime dönüştürür.
    """

    if not mac_address:
        return None

    clean_mac = str(
        mac_address
    ).strip().upper()

    if not clean_mac:
        return None

    return clean_mac[:17]


def normalize_seen_time(seen_at):
    """
    Cihazın görülme zamanını kontrol eder.
    """

    if not seen_at:
        return datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    try:
        parsed_time = datetime.strptime(
            str(seen_at),
            "%Y-%m-%d %H:%M:%S"
        )

        return parsed_time.strftime(
            "%Y-%m-%d %H:%M:%S"
        )

    except ValueError:
        return datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        )


def register_device(
    ip_value,
    mac_address=None,
    seen_at=None
):
    """
    Yerel ağdaki cihazı veritabanına kaydeder.

    Cihaz daha önce kaydedildiyse son görülme
    zamanını ve MAC adresini günceller.
    """

    return (
        save_devices(
            [
                {
                    "ip_address": ip_value,
                    "mac_address": mac_address,
                    "seen_at": seen_at,
                }
            ]
        )
        == 1
    )


def save_devices(devices):
    """
    Yerel ağ cihazlarını tek işlemde kaydeder.

    Cihaz daha önce kaydedildiyse son görülme zamanını
    ve MAC adresini günceller. Öğeler: ip_address,
    mac_address, seen_at. Kaydedilen cihaz sayısını
    döndürür.
    """

    rows = []

    for device in devices:
        ip_value = device.get("ip_address")

        if not is_local_ip(ip_value):
            continue

        seen_time = normalize_seen_time(device.get("seen_at"))

        rows.append(
            (
                str(ip_value).strip(),
                normalize_mac_address(device.get("mac_address")),
                seen_time,
                seen_time,
            )
        )

    if not rows:
        return 0

    with get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO devices (
                ip_address,
                mac_address,
                first_seen,
                last_seen
            )
            VALUES (?, ?, ?, ?)

            ON CONFLICT(ip_address)
            DO UPDATE SET
                mac_address = COALESCE(
                    excluded.mac_address,
                    devices.mac_address
                ),

                last_seen = MAX(
                    devices.last_seen,
                    excluded.last_seen
                )
            """,
            rows,
        )

    return len(rows)


def save_device_hostnames(hostnames):
    """
    DHCP ve mDNS duyurularından öğrenilen cihaz
    adlarını kaydeder. Cihaz yoksa yeni kayıt açılır.

    Öğeler: ip_address, hostname, hostname_source,
    mac_address, seen_at
    """

    rows = [
        (
            str(item["ip_address"]).strip(),
            normalize_mac_address(item.get("mac_address")),
            normalize_seen_time(item.get("seen_at")),
            normalize_seen_time(item.get("seen_at")),
            item["hostname"],
            item["hostname_source"],
        )
        for item in hostnames
        if is_local_ip(item.get("ip_address"))
    ]

    if not rows:
        return 0

    with get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO devices (
                ip_address,
                mac_address,
                first_seen,
                last_seen,
                hostname,
                hostname_source
            )
            VALUES (?, ?, ?, ?, ?, ?)

            ON CONFLICT(ip_address)
            DO UPDATE SET
                hostname = excluded.hostname,
                hostname_source = excluded.hostname_source,
                mac_address = COALESCE(
                    excluded.mac_address,
                    devices.mac_address
                ),
                last_seen = MAX(
                    devices.last_seen,
                    excluded.last_seen
                )
            """,
            rows
        )

    return len(rows)


def calculate_device_status(last_seen):
    """
    Son görülme zamanına göre cihazın
    çevrimiçi olup olmadığını hesaplar.
    """

    try:
        last_seen_time = datetime.strptime(
            last_seen,
            "%Y-%m-%d %H:%M:%S"
        )

    except (TypeError, ValueError):
        return "Offline"

    passed_seconds = (
        datetime.now() - last_seen_time
    ).total_seconds()

    if passed_seconds <= ONLINE_TIMEOUT_SECONDS:
        return "Online"

    return "Offline"


def get_devices():
    """
    Veritabanındaki yerel ağ cihazlarını döndürür.
    """

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                devices.id,
                devices.ip_address,
                devices.mac_address,
                devices.first_seen,
                devices.last_seen,
                devices.packet_count,
                devices.hostname,
                devices.hostname_source

            FROM devices

            ORDER BY devices.last_seen DESC
            """
        ).fetchall()

    top_domains = get_top_domains_by_device()
    this_computer = get_this_computer()

    devices = []

    for row in rows:
        device = dict(row)

        device["status"] = calculate_device_status(
            device["last_seen"]
        )

        device["vendor"] = describe_vendor(
            device["mac_address"]
        )

        device["randomized_mac"] = is_randomized_mac(
            device["mac_address"]
        )

        device["is_this_computer"] = (
            device["ip_address"] in this_computer["addresses"]
        )

        device["name"] = get_device_label(
            device["ip_address"],
            device["hostname"],
            device["mac_address"]
        )

        device["top_domains"] = top_domains.get(
            device["ip_address"],
            []
        )

        devices.append(device)

    return devices


def get_device_summary(devices=None):
    """
    Toplam, çevrimiçi ve çevrimdışı
    cihaz sayılarını hesaplar.
    """

    if devices is None:
        devices = get_devices()

    total_devices = len(devices)

    online_devices = sum(
        1
        for device in devices
        if device["status"] == "Online"
    )

    offline_devices = (
        total_devices - online_devices
    )

    return {
        "total_devices": total_devices,
        "online_devices": online_devices,
        "offline_devices": offline_devices,
    }


def get_devices_data():
    """
    Cihazlar sayfasında kullanılacak
    bütün verileri tek sözlükte toplar.
    """

    devices = get_devices()

    return {
        "summary": get_device_summary(
            devices
        ),

        "devices": devices,

        "updated_at": datetime.now().strftime(
            "%Y-%m-%d %H:%M:%S"
        ),
    }