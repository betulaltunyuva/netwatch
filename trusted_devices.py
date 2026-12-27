"""
Güvenilir cihazlar: bazı kurallardan muaf tutulan yerel cihazlar.

"192.168.1.2 dns" gibi satırları okur ve yazar. Bir cihaz yalnızca
bazı kural gruplarından muaf olabilir; ARP spoofing kontrolü hiçbir
cihaz için atlanmaz.
"""

import ipaddress
from typing import Any

# Güvenilir cihazların muaf tutulabileceği kural grupları. Bir
# cihaz yalnızca bazı gruplardan muaf olabilir: ör. Pi-hole yalnızca
# "dns" grubundan muafsa, ele geçirilip tarama yaptığında yine
# uyarı verilir. ARP spoofing kontrolü hiçbir cihaz için atlanmaz.
TRUSTED_RULE_GROUPS: dict[str, tuple[str, ...]] = {
    "dns": ("HIGH_DNS_TRAFFIC",),
    "scan": ("PORT_SCAN", "UDP_SCAN"),
    "sweep": ("NETWORK_SWEEP",),
    "flood": ("SYN_FLOOD", "ICMP_FLOOD"),
    "traffic": ("TRAFFIC_ANOMALY",),
}

ALL_TRUSTED_GROUPS = frozenset(TRUSTED_RULE_GROUPS)

# Uyarı türü -> kural grubu
RULE_GROUP_OF_ALERT = {
    alert_type: group
    for group, alert_types in TRUSTED_RULE_GROUPS.items()
    for alert_type in alert_types
}


def parse_trusted_devices(value: Any) -> tuple[dict[str, frozenset[str]], str | None]:
    """
    Güvenilir cihaz listesini okur. Her adresin ardından isteğe
    bağlı olarak kural grupları gelir; grup yazılmazsa cihaz bütün
    gruplardan muaftır (eski ayarlarla aynı anlam):

        192.168.1.2 dns
        192.168.1.40 traffic flood
        192.168.1.5

    Satır, virgül veya boşlukla ayrılmış metin ya da metin listesi
    kabul edilir. ({adres: gruplar}, hata mesajı veya None) döndürür.
    """

    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        value = "\n".join(value)

    if not isinstance(value, str):
        return {}, "Must be a list of IP addresses."

    devices: dict[str, set[str]] = {}
    current: str | None = None

    for token in value.replace(",", " ").replace("+", " ").replace("=", " ").split():
        group = token.strip().lower()

        if group in TRUSTED_RULE_GROUPS or group == "all":
            if current is None:
                return {}, f"Write an IP address before the rule {token[:20]}."

            devices[current].update(ALL_TRUSTED_GROUPS if group == "all" else {group})
            continue

        address = read_ip_token(token)

        if address is None:
            return {}, (
                f"{token[:60]} is not a valid IP address or rule "
                f"({', '.join(TRUSTED_RULE_GROUPS)})."
            )

        current = address
        devices.setdefault(address, set())

    # Grup yazılmayan cihaz bütün kurallardan muaftır.
    return {
        address: frozenset(groups) if groups else ALL_TRUSTED_GROUPS
        for address, groups in devices.items()
    }, None


def read_ip_token(token: str) -> str | None:
    """Adresi tek biçimde döndürür; "192.168.1.2:" gibi iki nokta kabul edilir."""

    for candidate in (token, token[:-1] if token.endswith(":") else None):
        if not candidate:
            continue

        try:
            return str(ipaddress.ip_address(candidate))

        except ValueError:
            continue

    return None


def ip_sort_key(value: str) -> tuple[int, int]:
    """IP adreslerini sayısal sıraya göre dizer (IPv4 önce)."""

    address = ipaddress.ip_address(value)

    return (address.version, int(address))


def format_trusted_device(address: str, groups: frozenset[str]) -> str:
    """{adres: gruplar} kaydını "192.168.1.2 dns" biçiminde yazar."""

    if groups >= ALL_TRUSTED_GROUPS:
        return address

    ordered = [group for group in TRUSTED_RULE_GROUPS if group in groups]

    return " ".join([address, *ordered])


def format_trusted_devices(devices: dict[str, frozenset[str]]) -> list[str]:
    """Güvenilir cihazları adrese göre sıralı, okunabilir satırlar olarak yazar."""

    return [
        format_trusted_device(address, devices[address])
        for address in sorted(devices, key=ip_sort_key)
    ]
