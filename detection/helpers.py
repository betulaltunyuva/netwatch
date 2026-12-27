"""Uyarı mesajları ve yerel adresler için küçük yardımcılar."""

import ipaddress
from functools import lru_cache


def describe_duration(seconds: float) -> str:
    """Uyarı mesajı için "4 minutes" veya "40 seconds" gibi bir metin döndürür."""

    if seconds >= 120:
        return f"{round(seconds / 60)} minutes"

    return f"{max(1, round(seconds))} seconds"


def describe_target(
    destination_ip: str | None, destination_port: int | None = None
) -> str:
    """Uyarı mesajı için "on 10.0.0.5:80 " gibi bir metin döndürür."""

    if destination_ip is None:
        return ""

    if destination_port is None:
        return f"on {destination_ip} "

    return f"on {destination_ip}:{destination_port} "


# Ev ve ofis ağlarında kullanılan yerel adres aralıkları (RFC 1918,
# bağlantı-yerel ve IPv6 benzersiz yerel adresler). ipaddress'in
# is_private özelliği belgelerdeki örnek internet adreslerini de
# kapsadığı için aralıklar burada açıkça yazılır.
LOCAL_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
    )
)


@lru_cache(maxsize=4096)
def is_local_unicast(ip_value: str) -> bool:
    """
    Adres yerel ağdaki tek bir cihaz mı?

    Yerel aralıklardaki adresler sayılır; yayın (x.x.x.255),
    çok noktaya yayın ve internet adresleri sayılmaz.
    """

    try:
        address = ipaddress.ip_address(ip_value)

    except ValueError:
        return False

    if address.version == 4 and str(address).endswith((".255", ".0")):
        return False

    return any(address in network for network in LOCAL_NETWORKS)
