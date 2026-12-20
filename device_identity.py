import re
import socket
from functools import lru_cache
from typing import Any

try:
    # scapy.all bütün protokol katmanlarını yükler (paketlerin tam
    # çözümlenmesi için); sınıflar tanımlandıkları modüllerden alınır.
    import scapy.all  # noqa: F401
    from scapy.config import conf
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.dns import DNS
    from scapy.layers.inet import UDP

    SCAPY_AVAILABLE = True

except Exception:
    SCAPY_AVAILABLE = False


# (IP adresi, cihaz adı, kaynak, MAC adresi)
HostnameRecord = tuple[str, str, str, str | None]

DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
MDNS_PORT = 5353

# DNS kayıt türü: A (IPv4 adresi).
DNS_TYPE_A = 1

# Cihaz adlarında izin verilmeyen karakterler.
UNSAFE_HOSTNAME_CHARACTERS = re.compile(r"[^A-Za-z0-9 ._'()-]")

MAX_HOSTNAME_LENGTH = 63


def normalize_mac_text(mac_address: Any) -> str | None:
    """MAC adresini AA:BB:CC:DD:EE:FF biçimine getirir."""

    if not mac_address:
        return None

    clean_mac = str(mac_address).strip().upper().replace("-", ":")

    if len(clean_mac) != 17:
        return None

    return clean_mac


def is_randomized_mac(mac_address: Any) -> bool:
    """
    MAC adresinin yerel olarak atanmış (rastgele) olup
    olmadığını kontrol eder.

    Güncel telefonlar ve bilgisayarlar gizlilik için her
    ağda farklı bir rastgele MAC adresi kullanır. Bu
    adreslerin üreticisi bulunamaz.
    """

    clean_mac = normalize_mac_text(mac_address)

    if clean_mac is None:
        return False

    try:
        first_octet = int(clean_mac[:2], 16)

    except ValueError:
        return False

    return bool(first_octet & 0x02)


@lru_cache(maxsize=4096)
def get_mac_vendor(mac_address: Any) -> str | None:
    """
    MAC adresinin ilk baytlarından (OUI) cihaz
    üreticisini bulur. Bulamazsa None döndürür.

    Scapy ile gelen çevrimdışı IEEE veritabanı kullanılır;
    internete istek gönderilmez.
    """

    clean_mac = normalize_mac_text(mac_address)

    if clean_mac is None or not SCAPY_AVAILABLE:
        return None

    try:
        vendor = conf.manufdb._get_manuf(clean_mac)

    except Exception:
        return None

    # Bilinmeyen adreslerde Scapy MAC adresini aynen döndürür.
    if not vendor or vendor.upper() == clean_mac:
        return None

    return str(vendor)


def describe_vendor(mac_address: Any) -> str | None:
    """
    Arayüzde gösterilecek üretici bilgisini döndürür.
    """

    vendor = get_mac_vendor(mac_address)

    if vendor:
        return vendor

    if is_randomized_mac(mac_address):
        return "Private (randomized) MAC"

    return None


def normalize_hostname(value: Any) -> str | None:
    """
    Cihaz adını temizler. Geçersizse None döndürür.

    Örnek: b"Betuls-iPhone.local." -> "Betuls-iPhone"
    """

    if value is None:
        return None

    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")

    hostname = str(value).strip().rstrip(".")

    if hostname.lower().endswith(".local"):
        hostname = hostname[: -len(".local")]

    hostname = UNSAFE_HOSTNAME_CHARACTERS.sub("", hostname).strip()

    if not hostname:
        return None

    return hostname[:MAX_HOSTNAME_LENGTH]


def extract_dhcp_hostname(packet: Any) -> list[HostnameRecord]:
    """
    Cihazın ağa bağlanırken DHCP isteğinde gönderdiği
    adı okur. (ip, ad, kaynak, mac) listesi döndürür.
    """

    if not packet.haslayer(DHCP) or not packet.haslayer(BOOTP):
        return []

    udp_layer = packet[UDP]

    if (
        int(udp_layer.sport) != DHCP_CLIENT_PORT
        or int(udp_layer.dport) != DHCP_SERVER_PORT
    ):
        return []

    options = {}

    for option in packet[DHCP].options:
        if isinstance(option, tuple) and len(option) >= 2:
            options[option[0]] = option[1]

    hostname = normalize_hostname(options.get("hostname"))

    if hostname is None:
        return []

    bootp_layer = packet[BOOTP]

    # Cihaz yeni bağlanıyorsa istediği adresi,
    # adresini yeniliyorsa mevcut adresini gönderir.
    ip_value = str(options.get("requested_addr") or bootp_layer.ciaddr or "")

    if not ip_value or ip_value == "0.0.0.0":
        return []

    mac_address = ":".join(f"{byte:02X}" for byte in bytes(bootp_layer.chaddr)[:6])

    return [(ip_value, hostname, "DHCP", mac_address)]


def extract_mdns_hostnames(packet: Any) -> list[HostnameRecord]:
    """
    mDNS (Bonjour) duyurularındaki cihaz adlarını okur.

    Apple cihazları, yazıcılar ve akıllı TV'ler adlarını
    "Cihaz-Adi.local" biçiminde duyurur.
    """

    if not packet.haslayer(DNS):
        return []

    if int(packet[UDP].sport) != MDNS_PORT:
        return []

    dns_layer = packet[DNS]

    if int(dns_layer.qr) != 1:
        return []

    records = []

    for section in (dns_layer.an, dns_layer.ar):
        if section is None:
            continue

        if not isinstance(section, list):
            section = [section]

        records.extend(section)

    hostnames: list[HostnameRecord] = []

    for record in records:
        if getattr(record, "type", None) != DNS_TYPE_A:
            continue

        record_name = getattr(record, "rrname", b"")

        if isinstance(record_name, bytes):
            record_name = record_name.decode("utf-8", errors="ignore")

        if not record_name.lower().rstrip(".").endswith(".local"):
            continue

        hostname = normalize_hostname(record_name)
        ip_value = str(getattr(record, "rdata", "") or "")

        if hostname and ip_value:
            hostnames.append((ip_value, hostname, "mDNS", None))

    return hostnames


def extract_hostnames(packet: Any) -> list[HostnameRecord]:
    """
    Paketteki cihaz adı duyurularını döndürür.

    Liste öğeleri: (ip, ad, kaynak, mac)
    """

    if not SCAPY_AVAILABLE or not packet.haslayer(UDP):
        return []

    return extract_dhcp_hostname(packet) + extract_mdns_hostnames(packet)


@lru_cache(maxsize=1)
def get_this_computer() -> dict[str, Any]:
    """
    NetWatch'ın çalıştığı bilgisayarın adını ve
    IPv4 adreslerini döndürür.
    """

    try:
        hostname = socket.gethostname()

    except OSError:
        return {
            "hostname": None,
            "addresses": frozenset(),
        }

    addresses = set()

    try:
        addresses.update(socket.gethostbyname_ex(hostname)[2])

    except OSError:
        pass

    # Bilgisayar DNS sorgularını IPv6 adresinden de
    # gönderebilir. fe80::1%12 -> fe80::1
    try:
        for address_info in socket.getaddrinfo(hostname, None, socket.AF_INET6):
            addresses.add(str(address_info[4][0]).split("%")[0].lower())

    except OSError:
        pass

    return {
        "hostname": normalize_hostname(hostname),
        "addresses": frozenset(addresses),
    }
