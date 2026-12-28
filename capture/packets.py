"""Scapy paketleri için küçük yardımcılar: ICMP türü ve paket zamanı."""

from time import time
from typing import Any

try:
    # Önce scapy.all: katmanlar her zaman aynı sırayla yüklenir.
    import scapy.all  # noqa: F401
    from scapy.layers.inet import ICMP
    from scapy.layers.inet6 import ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6

except Exception:
    # Scapy yoksa sniffer.py örnek veriye geçer; bu yardımcılar çağrılmaz.
    pass


def is_icmp_packet(packet: Any) -> bool:
    """
    Paketin ICMP (IPv4) veya ICMPv6
    içerip içermediğini kontrol eder.
    """

    if packet.haslayer(ICMP):
        return True

    # Scapy her ICMPv6 mesaj türü için ayrı bir
    # katman sınıfı kullanır (ICMPv6EchoRequest vb.).
    return any(layer.__name__.startswith("ICMPv6") for layer in packet.layers())


# Cevap ve hata mesajı olan ICMP (IPv4) türleri: echo reply,
# destination unreachable, source quench, redirect, time
# exceeded, parameter problem, timestamp / info / mask reply.
ICMP_RESPONSE_TYPES = {0, 3, 4, 5, 11, 12, 14, 16, 18}


# ICMPv6'da 128'den küçük türler hata mesajıdır; 129 echo reply, 136
# komşu duyurusudur (NDP, ARP yanıtının karşılığı).
ICMPV6_RESPONSE_TYPES = {129, 136}


def is_icmp_response(packet: Any) -> bool:
    """
    ICMP paketinin bir cevap veya hata mesajı olup
    olmadığını döndürür. Bunlar başka bir trafiğe
    karşılık gönderilir ve flood kuralında sayılmaz.
    """

    if packet.haslayer(ICMP):
        return int(packet[ICMP].type) in ICMP_RESPONSE_TYPES

    for layer in packet.layers():
        if layer.__name__.startswith("ICMPv6"):
            icmp_type = int(packet[layer].type)

            return icmp_type < 128 or icmp_type in ICMPV6_RESPONSE_TYPES

    return False


def read_neighbor_advertisement(packet: Any) -> tuple[str, str, bool] | None:
    """
    IPv6 komşu duyurusunu (adres, MAC, override) olarak döndürür.

    Adres-MAC eşleşmesi içermeyen paketler için None. Hop limit 255
    değilse paket yerel ağdan gelmemiştir; cihazlar gibi NetWatch da
    onu yok sayar (RFC 4861).
    """

    if not packet.haslayer(ICMPv6ND_NA) or not packet.haslayer(ICMPv6NDOptDstLLAddr):
        return None

    if int(packet[IPv6].hlim) != 255:
        return None

    advertisement = packet[ICMPv6ND_NA]

    return (
        str(advertisement.tgt),
        str(packet[ICMPv6NDOptDstLLAddr].lladdr),
        bool(advertisement.O),
    )


def get_packet_time(packet: Any) -> float:
    """
    Paketin yakalandığı zamanı (Unix zamanı) döndürür.

    Tespit kuralları işlenme anına değil bu zamana bakar;
    böylece yoğun anlarda geciken paketler ve kayıtlı
    trafik (PCAP) doğru zaman aralıklarıyla değerlendirilir.
    """

    try:
        return float(packet.time)

    except (AttributeError, TypeError, ValueError):
        return time()
