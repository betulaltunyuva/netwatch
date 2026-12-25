from collections.abc import Iterable
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from typing import Any

from database import get_connection
from device_identity import (
    describe_vendor,
    get_this_computer,
    is_randomized_mac,
)
from domain_manager import get_device_label, get_top_domains_by_device

# Bir cihazın kaç saniye boyunca
# çevrimiçi kabul edileceğini belirler.
ONLINE_TIMEOUT_SECONDS = 120

# IPv6'da yalnızca kalıcı yerel adresler cihaz olarak sayılır:
# link-local (fe80::/10) ve unique local (fc00::/7). İnternet
# adresleri sayılmaz; telefonların birkaç saatte bir değiştirdiği
# geçici (privacy) adresler de internet adresi olduğundan cihaz
# listesi aynı cihazın kopyalarıyla dolmaz.
IPV6_LOCAL_NETWORKS = (
    ip_network("fe80::/10"),
    ip_network("fc00::/7"),
)


def is_local_ip(ip_value: Any) -> bool:
    """
    IP adresinin yerel ağdaki bir cihaza ait olup
    olmadığını kontrol eder (özel IPv4, yerel IPv6).
    """

    try:
        parsed_ip = ip_address(str(ip_value).strip().split("%")[0])

    except ValueError:
        return False

    if parsed_ip.is_loopback or parsed_ip.is_multicast or parsed_ip.is_unspecified:
        return False

    if parsed_ip.version == 6:
        return any(parsed_ip in network for network in IPV6_LOCAL_NETWORKS)

    return parsed_ip.is_private


def normalize_ip(ip_value: Any) -> str:
    """
    Adresi tek biçimde yazar: IPv6 küçük harfli ve kısaltılmış,
    bölge eki (%eth0) olmadan. Aynı adres iki kez kaydedilmez.
    """

    text = str(ip_value).strip().split("%")[0]

    try:
        return str(ip_address(text))

    except ValueError:
        return text


def normalize_mac_address(mac_address: Any) -> str | None:
    """
    MAC adresini standart biçime dönüştürür.
    """

    if not mac_address:
        return None

    clean_mac = str(mac_address).strip().upper()

    if not clean_mac:
        return None

    return clean_mac[:17]


def normalize_seen_time(seen_at: Any) -> str:
    """
    Cihazın görülme zamanını kontrol eder.
    """

    if not seen_at:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    try:
        parsed_time = datetime.strptime(str(seen_at), "%Y-%m-%d %H:%M:%S")

        return parsed_time.strftime("%Y-%m-%d %H:%M:%S")

    except ValueError:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def register_device(
    ip_value: str, mac_address: str | None = None, seen_at: Any = None
) -> int:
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


def save_devices(devices: Iterable[dict[str, Any]]) -> int:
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
                normalize_ip(ip_value),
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


# Cihaz listesi bu kadar dakikadır tutulmuyorsa yeni cihaz
# uyarısı verilmez: ilk çalıştırmada ağdaki bütün cihazlar
# "yeni" görünür ve bir uyarı yığını oluşur.
NEW_DEVICE_LEARNING_MINUTES = 30


def find_new_devices(
    devices: Iterable[dict[str, Any]],
    learning_minutes: int = NEW_DEVICE_LEARNING_MINUTES,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """
    Daha önce hiç görülmemiş MAC adresli cihazları döndürür.
    save_devices'tan önce çağrılır.

    Cihaz MAC adresiyle tanınır: IP adresi değişen (DHCP)
    cihaz yeni sayılmaz, eski bir cihazın IP adresini alan
    başka bir cihaz yeni sayılır. MAC adresi bilinmeyen
    kayıtlar atlanır. Aynı cihazın IPv4 ve IPv6 adresleri
    tek cihazdır.
    """

    candidates: dict[str, dict[str, Any]] = {}

    for device in devices:
        mac_address = normalize_mac_address(device.get("mac_address"))

        if mac_address is None or not is_local_ip(device.get("ip_address")):
            continue

        # Aynı toplu kayıtta önce gelen adres (genellikle IPv4) kullanılır.
        candidates.setdefault(mac_address, device)

    if not candidates:
        return []

    now = now or datetime.now()
    learned_since = (now - timedelta(minutes=learning_minutes)).strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    with get_connection() as connection:
        oldest = connection.execute("SELECT MIN(first_seen) FROM devices").fetchone()[0]

        if oldest is None or oldest > learned_since:
            return []

        placeholders = ",".join("?" * len(candidates))
        known = {
            row[0]
            for row in connection.execute(
                f"SELECT DISTINCT mac_address FROM devices "
                f"WHERE mac_address IN ({placeholders})",
                list(candidates),
            )
        }

    return [
        {
            "ip_address": normalize_ip(device.get("ip_address")),
            "mac_address": mac_address,
            "seen_at": normalize_seen_time(device.get("seen_at")),
        }
        for mac_address, device in candidates.items()
        if mac_address not in known
    ]


def create_new_device_alert(
    device: dict[str, Any], hostname: str | None = None
) -> dict[str, Any]:
    """
    Yeni cihaz için uyarı oluşturur. Gizli (rastgele) MAC
    adresli cihazlar düşük önemle bildirilir: telefonlar bu
    adresi zaman zaman değiştirir ve tekrar "yeni" görünebilir.
    """

    mac_address = device["mac_address"]
    details = [mac_address]
    vendor = describe_vendor(mac_address)

    if hostname:
        details.insert(0, hostname)

    if vendor:
        details.append(vendor)

    private = is_randomized_mac(mac_address)
    message = (
        f"New device on the network: {device['ip_address']} "
        f"({', '.join(details)}). It has not been seen on this network before."
    )

    if private:
        message += (
            " It uses a private MAC address, so it may be a known phone or "
            "laptop that changed its address."
        )

    return {
        "alert_type": "NEW_DEVICE",
        "severity": "LOW" if private else "MEDIUM",
        "message": message,
        "source_ip": device["ip_address"],
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }


def save_device_hostnames(hostnames: Iterable[dict[str, Any]]) -> int:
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
            rows,
        )

    return len(rows)


def calculate_device_status(last_seen: Any) -> str:
    """
    Son görülme zamanına göre cihazın
    çevrimiçi olup olmadığını hesaplar.
    """

    try:
        last_seen_time = datetime.strptime(last_seen, "%Y-%m-%d %H:%M:%S")

    except (TypeError, ValueError):
        return "Offline"

    passed_seconds = (datetime.now() - last_seen_time).total_seconds()

    if passed_seconds <= ONLINE_TIMEOUT_SECONDS:
        return "Online"

    return "Offline"


def get_devices() -> list[dict[str, Any]]:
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
                devices.hostname_source,
                device_baselines.mean_packets AS usual_packets_per_minute,
                COALESCE(device_baselines.learned_minutes, 0) AS learned_minutes

            FROM devices

            LEFT JOIN device_baselines
                ON device_baselines.ip_address = devices.ip_address

            ORDER BY devices.last_seen DESC
            """
        ).fetchall()

    top_domains = get_top_domains_by_device()
    this_computer = get_this_computer()

    devices = []

    for row in merge_ipv6_addresses([dict(row) for row in rows]):
        device = row

        device["status"] = calculate_device_status(device["last_seen"])

        device["vendor"] = describe_vendor(device["mac_address"])

        device["randomized_mac"] = is_randomized_mac(device["mac_address"])

        device["is_this_computer"] = device["ip_address"] in this_computer["addresses"]

        device["name"] = get_device_label(
            device["ip_address"], device["hostname"], device["mac_address"]
        )

        if not device["is_this_computer"]:
            device["is_this_computer"] = any(
                address in this_computer["addresses"]
                for address in device["ipv6_addresses"]
            )

        device["top_domains"] = merge_top_domains(
            top_domains,
            [device["ip_address"]] + device["ipv6_addresses"],
        )

        devices.append(device)

    return devices


def merge_ipv6_addresses(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Aynı MAC adresine sahip IPv6 kayıtlarını tek cihazda toplar.

    Bir cihaz hem IPv4 hem IPv6 kullanır; ikisi ayrı satır olarak
    kaydedilir. MAC adresi aynıysa IPv6 adresi, o MAC'in en son
    görülen IPv4 satırına eklenir. IPv4'ü olmayan cihazın IPv6
    adresleri de kendi aralarında birleşir. Satırlar en son
    görülene göre sıralı gelir.
    """

    merged: list[dict[str, Any]] = []
    owner_by_mac: dict[str, dict[str, Any]] = {}

    def is_ipv6(row: dict[str, Any]) -> bool:
        return ":" in str(row["ip_address"])

    # Önce IPv4 satırları sahip olur; IPv6 satırları ona eklenir.
    ordered = [row for row in rows if not is_ipv6(row)] + [
        row for row in rows if is_ipv6(row)
    ]

    for row in ordered:
        row.setdefault("ipv6_addresses", [])
        mac = row["mac_address"]
        owner = owner_by_mac.get(mac) if mac else None

        if owner is None or not is_ipv6(row):
            if mac and mac not in owner_by_mac:
                owner_by_mac[mac] = row

            merged.append(row)
            continue

        owner["ipv6_addresses"].append(row["ip_address"])
        owner["first_seen"] = min(owner["first_seen"], row["first_seen"])
        owner["last_seen"] = max(owner["last_seen"], row["last_seen"])
        owner["packet_count"] += row["packet_count"]
        owner["hostname"] = owner["hostname"] or row["hostname"]
        owner["hostname_source"] = owner["hostname_source"] or row["hostname_source"]

    merged.sort(key=lambda row: row["last_seen"], reverse=True)

    return merged


def merge_top_domains(
    top_domains: dict[str, list[str]], addresses: list[str]
) -> list[str]:
    """Bir cihazın bütün adreslerinin alan adlarını sırayla birleştirir."""

    result: list[str] = []

    for address in addresses:
        for domain in top_domains.get(address, []):
            if domain not in result:
                result.append(domain)

    return result[:3]


def get_device_summary(devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """
    Toplam, çevrimiçi ve çevrimdışı
    cihaz sayılarını hesaplar.
    """

    if devices is None:
        devices = get_devices()

    total_devices = len(devices)

    online_devices = sum(1 for device in devices if device["status"] == "Online")

    offline_devices = total_devices - online_devices

    return {
        "total_devices": total_devices,
        "online_devices": online_devices,
        "offline_devices": offline_devices,
    }


def get_devices_data(learning_minutes: int | None = None) -> dict[str, Any]:
    """
    Cihazlar sayfasında kullanılacak
    bütün verileri tek sözlükte toplar.

    learning_minutes: olağandışı trafik tespitinin öğrenme
    süresi; sayfa cihazın öğrenmesinin bitip bitmediğini gösterir.
    """

    devices = get_devices()

    return {
        "summary": get_device_summary(devices),
        "devices": devices,
        "learning_minutes": learning_minutes,
        "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
