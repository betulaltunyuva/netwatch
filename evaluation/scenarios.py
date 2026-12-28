"""
Tespit kurallarını ölçmek için etiketli trafik senaryoları.

Her senaryo, bilinen bir aracın veya normal bir kullanımın
ağdaki davranışını taklit eden paketler üretir. Paketler
Scapy ile oluşturulur; gerçek bir ağdan kayıt yapılmaz.
Zaman damgaları sabit bir başlangıçtan itibaren verilir ve
rastgele değerler sabit tohumla üretilir, böylece sonuçlar
her çalıştırmada aynıdır.

Senaryolar gerçek dünyanın birebir kopyası değildir; araçların
belgelenmiş zamanlama ve paket desenlerine dayanan
modellerdir. Amaç, kuralların güçlü ve zayıf yanlarını
tekrarlanabilir biçimde görmektir.
"""

import random
from collections.abc import Callable
from dataclasses import dataclass

import scapy.all  # noqa: F401  (bütün katmanları yükler)
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6NDOptDstLLAddr,
    ICMPv6NDOptSrcLLAddr,
    IPv6,
)
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw

# Senaryoların başlangıç zamanı (Unix zamanı).
START_TIME = 1_800_000_000.0

ROUTER_IP = "192.168.1.1"
ROUTER_MAC = "50:c7:bf:1a:2b:01"
ROUTER_IPV6 = "fe80::1"
ATTACKER_IP = "192.168.1.66"
ATTACKER_MAC = "de:ad:be:ef:00:66"
VICTIM_IP = "192.168.1.10"
VICTIM_MAC = "3c:a9:f4:5e:10:22"
LAPTOP_IP = "192.168.1.21"
LAPTOP_MAC = "3c:22:fb:7a:41:0c"
TV_IP = "192.168.1.23"
TV_MAC = "8c:79:f5:33:9e:12"
PIHOLE_IP = "192.168.1.5"
PIHOLE_MAC = "b8:27:eb:4d:21:7f"
NAS_IP = "192.168.1.30"
NAS_MAC = "3c:d9:2b:61:08:5a"

# nmap'in en sık taradığı TCP portlarından bir bölümü
# ve geri kalanı 1-1024 aralığından.
COMMON_TCP_PORTS = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306, 8080,
    1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465, 548, 113,
    81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000, 32768, 554,
]  # fmt: skip

# nmap -sU --top-ports listesinin başındaki UDP portları.
COMMON_UDP_PORTS = [
    631, 161, 137, 123, 138, 1434, 445, 135, 67, 53, 139, 500, 68, 520,
    1900, 4500, 514, 49152, 162, 69, 5353, 111, 49154, 1701, 998, 996,
    997, 999, 3283, 49153, 1812, 136, 2222, 2049, 32768, 5060, 1025, 1433,
]  # fmt: skip


@dataclass(frozen=True)
class Scenario:
    """Etiketli bir trafik senaryosu."""

    key: str
    name: str
    kind: str  # "attack" veya "benign"
    description: str
    # Saldırı senaryosunda beklenen uyarı türü ve kaynağı.
    expected_alert: str | None
    expected_source: str | None
    build: Callable[[random.Random], list[Packet]]
    # Ayarlar sayfasında güvenilir olarak işaretlenmiş cihazlar.
    trusted_ips: tuple[str, ...] = ()
    # Saldırının başladığı an (senaryo başından saniye). Öğrenen
    # tespit senaryolarında önce normal trafik oynatılır.
    attack_start: float = 0.0


# Bilinen yerel cihazların MAC adresleri. İnternete giden
# paketler modemin MAC adresine gönderilir.
KNOWN_MACS = {
    ROUTER_IP: ROUTER_MAC,
    ATTACKER_IP: ATTACKER_MAC,
    VICTIM_IP: VICTIM_MAC,
    LAPTOP_IP: LAPTOP_MAC,
    TV_IP: TV_MAC,
    PIHOLE_IP: PIHOLE_MAC,
    NAS_IP: NAS_MAC,
}

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


def destination_mac(dst_ip: str) -> str:
    """
    Hedef MAC adresini açıkça belirler.

    Belirtilmezse Scapy paketi oluştururken adresi öğrenmek
    için gerçek ağa ARP sorusu gönderir; senaryolar hiçbir
    zaman ağa paket göndermemelidir.
    """

    if dst_ip.endswith(".255") or dst_ip.startswith(("224.", "239.")):
        return BROADCAST_MAC

    return KNOWN_MACS.get(dst_ip, ROUTER_MAC)


def frame(src_mac: str, dst_ip: str) -> Packet:
    return Ether(src=src_mac, dst=destination_mac(dst_ip))


def stamp(packet: Packet, offset: float) -> Packet:
    """
    Paketi yakalanmış bir paket gibi ham baytlardan yeniden
    okur ve başlangıçtan itibaren saniye cinsinden zaman verir.
    """

    captured = Ether(bytes(packet))
    captured.time = START_TIME + offset
    return captured


def tcp(
    src_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    flags: str,
    offset: float,
    payload: bytes = b"",
) -> Packet:
    packet = frame(src_mac, dst_ip) / IP(src=src_ip, dst=dst_ip)
    packet = packet / TCP(sport=sport, dport=dport, flags=flags)

    if payload:
        packet = packet / Raw(payload)

    return stamp(packet, offset)


def udp(
    src_mac: str,
    src_ip: str,
    dst_ip: str,
    sport: int,
    dport: int,
    offset: float,
    payload: bytes = b"x",
) -> Packet:
    packet = frame(src_mac, dst_ip) / IP(src=src_ip, dst=dst_ip)
    packet = packet / UDP(sport=sport, dport=dport) / Raw(payload)

    return stamp(packet, offset)


def dns_query(
    src_mac: str, src_ip: str, dst_ip: str, name: str, offset: float, sport: int
) -> Packet:
    packet = frame(src_mac, dst_ip) / IP(src=src_ip, dst=dst_ip)
    packet = packet / UDP(sport=sport, dport=53) / DNS(rd=1, qd=DNSQR(qname=name))

    return stamp(packet, offset)


def dns_answer(
    src_mac: str, src_ip: str, dst_ip: str, name: str, offset: float, dport: int
) -> Packet:
    packet = frame(src_mac, dst_ip) / IP(src=src_ip, dst=dst_ip)
    packet = packet / UDP(sport=53, dport=dport)
    packet = packet / DNS(qr=1, rd=1, ra=1, qd=DNSQR(qname=name))

    return stamp(packet, offset)


def icmp(
    src_mac: str, src_ip: str, dst_ip: str, icmp_type: int, offset: float
) -> Packet:
    packet = frame(src_mac, dst_ip) / IP(src=src_ip, dst=dst_ip) / ICMP(type=icmp_type)

    return stamp(packet, offset)


def arp_reply(ip_value: str, mac_address: str, offset: float) -> Packet:
    packet = Ether(src=mac_address, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, psrc=ip_value, hwsrc=mac_address
    )

    return stamp(packet, offset)


def arp_request(src_mac: str, src_ip: str, target_ip: str, offset: float) -> Packet:
    packet = Ether(src=src_mac, dst=BROADCAST_MAC) / ARP(
        op=1, hwsrc=src_mac, psrc=src_ip, pdst=target_ip
    )

    return stamp(packet, offset)


def neighbor_solicitation(
    src_mac: str, src_ip: str, dst_mac: str, target_ip: str, offset: float
) -> Packet:
    packet = (
        Ether(src=src_mac, dst=dst_mac)
        / IPv6(src=src_ip, dst=target_ip, hlim=255)
        / ICMPv6ND_NS(tgt=target_ip)
        / ICMPv6NDOptSrcLLAddr(lladdr=src_mac)
    )

    return stamp(packet, offset)


def neighbor_advertisement(
    ip_value: str,
    mac_address: str,
    offset: float,
    dst_ip: str = "ff02::1",
    dst_mac: str = "33:33:00:00:00:01",
) -> Packet:
    packet = (
        Ether(src=mac_address, dst=dst_mac)
        / IPv6(src=ip_value, dst=dst_ip, hlim=255)
        / ICMPv6ND_NA(tgt=ip_value, R=0, S=int(dst_ip != "ff02::1"), O=1)
        / ICMPv6NDOptDstLLAddr(lladdr=mac_address)
    )

    return stamp(packet, offset)


def scan_ports(rng: random.Random, count: int) -> list[int]:
    """nmap'in sırasına benzer: önce sık portlar, sonra karışık 1-1024."""

    remaining = [port for port in range(1, 1025) if port not in COMMON_TCP_PORTS]
    rng.shuffle(remaining)

    return (COMMON_TCP_PORTS + remaining)[:count]


# --- Saldırılar ---------------------------------------------------------


def tcp_syn_scan(rng: random.Random, count: int, interval: float) -> list[Packet]:
    """Kurban SYN/ACK (açık) veya RST (kapalı) ile cevap verir."""

    packets = []
    open_ports = {22, 80, 443}

    for index, port in enumerate(scan_ports(rng, count)):
        offset = index * interval
        sport = 40000 + rng.randrange(20000)

        packets.append(
            tcp(ATTACKER_MAC, ATTACKER_IP, VICTIM_IP, sport, port, "S", offset)
        )

        reply_flags = "SA" if port in open_ports else "RA"
        packets.append(
            tcp(
                VICTIM_MAC,
                VICTIM_IP,
                ATTACKER_IP,
                port,
                sport,
                reply_flags,
                offset + 0.0005,
            )
        )

    return packets


def build_nmap_default_scan(rng: random.Random) -> list[Packet]:
    # -sS -T3: yerel ağda saniyede yüzlerce deneme.
    return tcp_syn_scan(rng, count=1000, interval=0.002)


def build_nmap_polite_scan(rng: random.Random) -> list[Packet]:
    # -T2: denemeler arasında 0.4 saniye.
    return tcp_syn_scan(rng, count=200, interval=0.4)


def build_nmap_sneaky_scan(rng: random.Random) -> list[Packet]:
    # -T1: denemeler arasında 15 saniye.
    return tcp_syn_scan(rng, count=60, interval=15)


def build_nmap_udp_scan(rng: random.Random) -> list[Packet]:
    # -sU: kapalı portlar ICMP "port unreachable" ile cevaplanır;
    # Linux bu cevapları saniyede bir ile sınırlar.
    packets = []

    for index, port in enumerate(COMMON_UDP_PORTS):
        offset = index * 0.05
        packets.append(
            udp(ATTACKER_MAC, ATTACKER_IP, VICTIM_IP, 45000 + index, port, offset)
        )

    for second in range(int(len(COMMON_UDP_PORTS) * 0.05) + 1):
        packets.append(icmp(VICTIM_MAC, VICTIM_IP, ATTACKER_IP, 3, second + 0.01))

    return packets


def build_syn_flood(rng: random.Random) -> list[Packet]:
    # hping3 -S --flood -p 80: tek kaynaktan çok hızlı SYN.
    return [
        tcp(
            ATTACKER_MAC,
            ATTACKER_IP,
            VICTIM_IP,
            1024 + rng.randrange(60000),
            80,
            "S",
            index * 0.0005,
        )
        for index in range(2000)
    ]


def build_spoofed_syn_flood(rng: random.Random) -> list[Packet]:
    # hping3 -S --flood --rand-source: her paket farklı sahte kaynaktan.
    packets = []

    for index in range(2000):
        source_ip = (
            f"{rng.randrange(1, 224)}.{rng.randrange(256)}."
            f"{rng.randrange(256)}.{rng.randrange(1, 255)}"
        )
        packets.append(
            tcp(
                ROUTER_MAC,
                source_ip,
                VICTIM_IP,
                1024 + rng.randrange(60000),
                80,
                "S",
                index * 0.0005,
            )
        )

    return packets


def build_ping_flood(rng: random.Random) -> list[Packet]:
    # ping -f: kurban her isteğe cevap verir.
    packets = []

    for index in range(1000):
        offset = index * 0.005
        packets.append(icmp(ATTACKER_MAC, ATTACKER_IP, VICTIM_IP, 8, offset))
        packets.append(icmp(VICTIM_MAC, VICTIM_IP, ATTACKER_IP, 0, offset + 0.0003))

    return packets


def build_arp_spoofing(rng: random.Random) -> list[Packet]:
    # arpspoof: saldırgan modemin IP'sini kendi MAC adresiyle
    # iki saniyede bir duyurur; modem de ara sıra cevap verir.
    packets = [arp_reply(ROUTER_IP, ROUTER_MAC, 0)]

    for index in range(15):
        packets.append(arp_reply(ROUTER_IP, ATTACKER_MAC, 1 + index * 2))

    packets.append(arp_reply(ROUTER_IP, ROUTER_MAC, 12.5))

    return sorted(packets, key=lambda packet: packet.time)


def build_ndp_spoofing(rng: random.Random) -> list[Packet]:
    # parasite6 / ettercap benzeri: modemin IPv6 adresi saldırganın
    # MAC adresiyle bütün cihazlara duyurulur; modem ara sıra cevap verir.
    packets = [neighbor_advertisement(ROUTER_IPV6, ROUTER_MAC, 0)]

    for index in range(15):
        packets.append(neighbor_advertisement(ROUTER_IPV6, ATTACKER_MAC, 1 + index * 2))

    packets.append(neighbor_advertisement(ROUTER_IPV6, ROUTER_MAC, 12.5))

    return sorted(packets, key=lambda packet: packet.time)


def build_dns_tunnel(rng: random.Random) -> list[Packet]:
    # iodine benzeri: veri, uzun rastgele alt alan adlarıyla
    # saniyede 50 sorgu olarak dışarı taşınır.
    packets = []

    for index in range(1000):
        offset = index * 0.02
        label = "".join(
            rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40)
        )
        name = f"{label}.t.tunnel-example.net"
        sport = 30000 + rng.randrange(30000)
        packets.append(dns_query(TV_MAC, TV_IP, ROUTER_IP, name, offset, sport))
        packets.append(
            dns_answer(ROUTER_MAC, ROUTER_IP, TV_IP, name, offset + 0.01, sport)
        )

    return packets


# --- Normal trafik ------------------------------------------------------


def build_web_browsing(rng: random.Random) -> list[Packet]:
    # 12 sitenin açılması: her site için DNS, birkaç HTTPS
    # bağlantısı ve veri paketleri.
    packets = []
    sites = [f"203.0.113.{index}" for index in range(10, 22)]

    for site_index, server in enumerate(sites):
        start = site_index * 0.8
        sport = 50000 + rng.randrange(10000)
        name = f"www.site{site_index}.example"
        packets.append(dns_query(LAPTOP_MAC, LAPTOP_IP, ROUTER_IP, name, start, sport))
        packets.append(
            dns_answer(ROUTER_MAC, ROUTER_IP, LAPTOP_IP, name, start + 0.02, sport)
        )

        for connection in range(4):
            client_port = 52000 + site_index * 10 + connection
            offset = start + 0.05 + connection * 0.03
            dport = 80 if connection == 3 else 443
            packets.append(
                tcp(LAPTOP_MAC, LAPTOP_IP, server, client_port, dport, "S", offset)
            )
            packets.append(
                tcp(
                    ROUTER_MAC,
                    server,
                    LAPTOP_IP,
                    dport,
                    client_port,
                    "SA",
                    offset + 0.02,
                )
            )

            for data in range(10):
                packets.append(
                    tcp(ROUTER_MAC, server, LAPTOP_IP, dport, client_port, "PA", offset + 0.05 + data * 0.01, b"d" * 1200)
                )  # fmt: skip

    return sorted(packets, key=lambda packet: packet.time)


def build_quic_video(rng: random.Random) -> list[Packet]:
    # QUIC (HTTP/3) video: UDP 443 üzerinden yoğun akış.
    packets = []
    server = "198.51.100.40"

    for index in range(3000):
        offset = index * 0.003

        if index % 10 == 0:
            packets.append(udp(TV_MAC, TV_IP, server, 51515, 443, offset, b"a" * 60))
        else:
            packets.append(
                udp(ROUTER_MAC, server, TV_IP, 443, 51515, offset, b"v" * 1200)
            )

    return packets


def build_windows_startup(rng: random.Random) -> list[Packet]:
    # Ağa katılan bir Windows bilgisayarın ilk saniyeleri:
    # DHCP, DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR ve SMB.
    packets = [
        udp(LAPTOP_MAC, "0.0.0.0", "255.255.255.255", 68, 67, 0.0),
        udp(LAPTOP_MAC, LAPTOP_IP, "255.255.255.255", 68, 67, 0.5),
        udp(LAPTOP_MAC, LAPTOP_IP, ROUTER_IP, 123, 123, 1.0),
        udp(LAPTOP_MAC, LAPTOP_IP, "192.168.1.255", 137, 137, 1.2),
        udp(LAPTOP_MAC, LAPTOP_IP, "192.168.1.255", 138, 138, 1.3),
        udp(LAPTOP_MAC, LAPTOP_IP, "239.255.255.250", 50000, 1900, 1.5),
        udp(LAPTOP_MAC, LAPTOP_IP, "224.0.0.251", 5353, 5353, 1.6),
        udp(LAPTOP_MAC, LAPTOP_IP, "224.0.0.252", 50001, 5355, 1.7),
    ]

    for index, name in enumerate(["wpad", "time.windows.com", "login.live.com", "nas"]):
        packets.append(
            dns_query(
                LAPTOP_MAC, LAPTOP_IP, ROUTER_IP, name, 2 + index * 0.1, 51000 + index
            )
        )

    for index, port in enumerate([445, 139, 445, 445]):
        packets.append(
            tcp(
                LAPTOP_MAC, LAPTOP_IP, NAS_IP, 49700 + index, port, "S", 3 + index * 0.2
            )
        )

    return sorted(packets, key=lambda packet: packet.time)


def build_pihole_peak(rng: random.Random) -> list[Packet]:
    # Evdeki bütün cihazların sorgularını ileten bir DNS filtresi
    # (Pi-hole) yoğun bir akşam saatinde: saniyede 15 sorgu.
    packets = []

    for index in range(300):
        offset = index / 15
        name = f"host{rng.randrange(400)}.example.com"
        sport = 20000 + rng.randrange(40000)
        packets.append(dns_query(PIHOLE_MAC, PIHOLE_IP, "1.1.1.1", name, offset, sport))
        packets.append(
            dns_answer(ROUTER_MAC, "1.1.1.1", PIHOLE_IP, name, offset + 0.015, sport)
        )

    return packets


def build_bittorrent(rng: random.Random) -> list[Packet]:
    # Torrent istemcisi: 10 saniyede 40 farklı eşe, her biri
    # kendi rastgele portunda TCP bağlantısı açar.
    packets = []

    for index in range(40):
        peer = f"{rng.randrange(1, 224)}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"
        port = 6881 + rng.randrange(50000)
        offset = index * 0.25
        packets.append(
            tcp(LAPTOP_MAC, LAPTOP_IP, peer, 50100 + index, port, "S", offset)
        )

    return packets


def build_uptime_monitor(rng: random.Random) -> list[Packet]:
    # Modemi saniyede bir pingleyen izleme aracı.
    packets = []

    for second in range(60):
        packets.append(icmp(NAS_MAC, NAS_IP, ROUTER_IP, 8, second))
        packets.append(icmp(ROUTER_MAC, ROUTER_IP, NAS_IP, 0, second + 0.001))

    return packets


def build_dhcp_address_reuse(rng: random.Random) -> list[Packet]:
    # Telefon ağdan ayrılır; 20 dakika sonra aynı IP başka
    # bir cihaza verilir.
    return [
        arp_reply("192.168.1.40", "a4:83:e7:11:22:33", 0),
        arp_reply("192.168.1.40", "a4:83:e7:11:22:33", 60),
        arp_reply("192.168.1.40", "f4:f5:d8:22:10:01", 60 + 20 * 60),
    ]


def build_speed_test(rng: random.Random) -> list[Packet]:
    # Hız testi: 2 saniyede 32 paralel bağlantı ve yoğun veri.
    packets = []
    server = "198.51.100.77"

    for index in range(32):
        offset = index * 0.06
        sport = 53000 + index
        packets.append(tcp(LAPTOP_MAC, LAPTOP_IP, server, sport, 8080, "S", offset))

        for data in range(40):
            packets.append(tcp(ROUTER_MAC, server, LAPTOP_IP, 8080, sport, "A", offset + 0.05 + data * 0.02, b"s" * 1400))  # fmt: skip

    return sorted(packets, key=lambda packet: packet.time)


# --- Ağ taramaları -------------------------------------------------------

# Taranan ağdaki açık cihazlar (MAC adresleriyle).
LIVE_HOSTS = {ip: mac for ip, mac in KNOWN_MACS.items() if ip != ATTACKER_IP}


def build_arp_ping_sweep(rng: random.Random) -> list[Packet]:
    # nmap -sn 192.168.1.0/24 (yönetici olarak, yerel ağda):
    # her adres için bir ARP isteği; açık cihazlar cevap verir.
    packets = []

    for index, host in enumerate(range(1, 255)):
        target = f"192.168.1.{host}"

        if target == ATTACKER_IP:
            continue

        offset = index * 0.004
        packets.append(arp_request(ATTACKER_MAC, ATTACKER_IP, target, offset))

        if target in LIVE_HOSTS:
            packets.append(arp_reply(target, LIVE_HOSTS[target], offset + 0.002))

    return packets


def build_icmp_ping_sweep(rng: random.Random) -> list[Packet]:
    # fping -g 10.20.0.0/24: başka bir yerel alt ağdaki 254 adrese
    # 10 ms arayla ping; birkaç cihaz cevap verir.
    packets = []
    live = {1, 7, 12, 40, 41}

    for host in range(1, 255):
        target = f"10.20.0.{host}"
        offset = host * 0.01
        packets.append(icmp(ATTACKER_MAC, ATTACKER_IP, target, 8, offset))

        if host in live:
            packets.append(icmp(ROUTER_MAC, target, ATTACKER_IP, 0, offset + 0.003))

    return packets


def build_smb_worm(rng: random.Random) -> list[Packet]:
    # Virüslü bir bilgisayar SMB (445) portunu ağdaki rastgele
    # adreslerde dener (WannaCry benzeri): 10 saniyede 100 adres.
    packets = []
    targets = rng.sample(
        [h for h in range(1, 255) if f"192.168.1.{h}" != VICTIM_IP], 100
    )

    for index, host in enumerate(targets):
        target = f"192.168.1.{host}"
        offset = index * 0.1
        sport = 49152 + index
        packets.append(tcp(VICTIM_MAC, VICTIM_IP, target, sport, 445, "S", offset))

        if target == NAS_IP:
            packets.append(
                tcp(NAS_MAC, NAS_IP, VICTIM_IP, 445, sport, "SA", offset + 0.001)
            )
        elif target in LIVE_HOSTS:
            packets.append(
                tcp(
                    LIVE_HOSTS[target],
                    target,
                    VICTIM_IP,
                    445,
                    sport,
                    "RA",
                    offset + 0.001,
                )
            )

    return packets


def build_slow_arp_sweep(rng: random.Random) -> list[Packet]:
    # Yavaş tarama: 3 saniyede bir adres (ör. nmap -sn --scan-delay 3s).
    packets = []

    for index, host in enumerate(range(100, 160)):
        target = f"192.168.1.{host}"
        packets.append(arp_request(ATTACKER_MAC, ATTACKER_IP, target, index * 3))

    return packets


def build_router_arp_refresh(rng: random.Random) -> list[Packet]:
    # 35 cihazlı kalabalık bir ev: modem her cihazın MAC adresini
    # yaklaşık dakikada bir ARP ile yeniler; cihazlar cevap verir.
    packets = []
    devices = [f"192.168.1.{host}" for host in range(100, 135)]

    for round_start in (0, 60, 120):
        for index, device in enumerate(devices):
            offset = round_start + rng.uniform(0, 60)
            mac = f"02:00:00:00:01:{index:02x}"
            packets.append(arp_request(ROUTER_MAC, ROUTER_IP, device, offset))
            packets.append(arp_reply(device, mac, offset + 0.002))

    return sorted(packets, key=lambda packet: packet.time)


def build_ipv6_neighbor_refresh(rng: random.Random) -> list[Packet]:
    # Aynı evin IPv6 tarafı: modem ve 35 cihaz birbirini yaklaşık
    # dakikada bir NDP ile yeniler.
    packets = []

    for round_start in (0, 60, 120):
        for index in range(35):
            device = f"fe80::200:ff:fe00:1{index:02x}"
            mac = f"02:00:00:00:01:{index:02x}"
            offset = round_start + rng.uniform(0, 60)

            packets.append(
                neighbor_solicitation(ROUTER_MAC, ROUTER_IPV6, mac, device, offset)
            )
            packets.append(
                neighbor_advertisement(
                    device, mac, offset + 0.002, ROUTER_IPV6, ROUTER_MAC
                )
            )

            offset = round_start + rng.uniform(0, 60)

            packets.append(
                neighbor_solicitation(mac, device, ROUTER_MAC, ROUTER_IPV6, offset)
            )
            packets.append(
                neighbor_advertisement(
                    ROUTER_IPV6, ROUTER_MAC, offset + 0.002, device, mac
                )
            )

    return sorted(packets, key=lambda packet: packet.time)


def build_smart_home_hub(rng: random.Random) -> list[Packet]:
    # Akıllı ev merkezi (ör. Home Assistant) 15 cihazın durumunu
    # 30 saniyede bir HTTP ile sorar.
    packets = []
    hub_ip = "192.168.1.40"
    hub_mac = "02:42:c0:a8:01:28"
    devices = [f"192.168.1.{host}" for host in range(150, 165)]

    for poll in range(4):
        for index, device in enumerate(devices):
            offset = poll * 30 + index * 0.05
            sport = 40000 + poll * 100 + index
            device_mac = f"02:00:00:00:02:{index:02x}"
            packets.append(tcp(hub_mac, hub_ip, device, sport, 80, "S", offset))
            packets.append(
                tcp(device_mac, device, hub_ip, 80, sport, "SA", offset + 0.002)
            )

    return sorted(packets, key=lambda packet: packet.time)


# --- Öğrenen tespit (olağandışı trafik) -------------------------------------

# Öğrenme süresinden (varsayılan 60 dakika) biraz uzun normal trafik.
LEARNING_MINUTES = 65
LEARNED_AT = LEARNING_MINUTES * 60

CAMERA_IP = "192.168.1.45"
CAMERA_MAC = "02:1a:11:c0:ff:45"
CLOUD_IP = "203.0.113.80"


def repeat(packet: Packet, offsets: list[float]) -> list[Packet]:
    """
    Aynı paketi verilen zamanlarda tekrarlar. Baytlar bir kez
    oluşturulur; uzun senaryolar böylece hızlı üretilir.
    """

    raw = bytes(packet)
    packets: list[Packet] = []

    for offset in offsets:
        captured = Ether(raw)
        captured.time = START_TIME + offset
        packets.append(captured)

    return packets


def normal_minutes(
    rng: random.Random,
    device_mac: str,
    device_ip: str,
    low: int,
    high: int,
    server_port: int,
) -> list[Packet]:
    """
    Cihazın öğrenme süresi boyunca her dakika low-high arası
    paket gönderip aynı kadar cevap aldığı normal trafik.
    """

    sent = frame(device_mac, CLOUD_IP) / IP(src=device_ip, dst=CLOUD_IP)
    sent = sent / TCP(sport=50000, dport=server_port, flags="PA") / Raw(b"x")
    reply = frame(ROUTER_MAC, device_ip) / IP(src=CLOUD_IP, dst=device_ip)
    reply = reply / TCP(sport=server_port, dport=50000, flags="A")

    offsets: list[float] = []

    for minute in range(LEARNING_MINUTES):
        count = rng.randint(low, high)
        offsets.extend(minute * 60 + index * 60 / count for index in range(count))

    packets = repeat(sent, offsets) + repeat(reply, [o + 0.01 for o in offsets])

    return sorted(packets, key=lambda packet: packet.time)


def build_iot_botnet_flood(rng: random.Random) -> list[Packet]:
    # Bir güvenlik kamerası saatlerce bulut sunucusuyla az miktarda
    # konuşur; sonra bir bot ağına katılıp bir internet sunucusuna
    # UDP flood gönderir (Mirai benzeri). Paketlere cevap gelmez.
    packets = normal_minutes(rng, CAMERA_MAC, CAMERA_IP, 8, 14, 8883)

    flood = frame(CAMERA_MAC, "198.51.100.20") / IP(src=CAMERA_IP, dst="198.51.100.20")
    flood = flood / UDP(sport=41000, dport=80) / Raw(b"x" * 64)

    return packets + repeat(flood, [LEARNED_AT + index * 0.02 for index in range(1500)])


def build_game_download(rng: random.Random) -> list[Packet]:
    # Dizüstü bilgisayar normal kullanımdan sonra bir dakika boyunca
    # büyük bir oyun güncellemesi indirir: her iki veri paketine
    # bir onay (ACK) paketi gönderir. Gönderilen 1.200 onay paketi
    # alışılmışın çok üstündedir ama cevapsız değildir.
    packets = normal_minutes(rng, LAPTOP_MAC, LAPTOP_IP, 15, 60, 443)

    data = frame(ROUTER_MAC, LAPTOP_IP) / IP(src=CLOUD_IP, dst=LAPTOP_IP)
    data = data / TCP(sport=443, dport=51000, flags="A") / Raw(b"x" * 1200)
    ack = frame(LAPTOP_MAC, CLOUD_IP) / IP(src=LAPTOP_IP, dst=CLOUD_IP)
    ack = ack / TCP(sport=51000, dport=443, flags="A")

    data_times = [LEARNED_AT + index * 0.025 for index in range(2400)]
    ack_times = [time + 0.001 for time in data_times[1::2]]

    download = repeat(data, data_times) + repeat(ack, ack_times)

    return packets + sorted(download, key=lambda packet: packet.time)


def build_cloud_backup(rng: random.Random) -> list[Packet]:
    # NAS sakin geçen bir saatten sonra bir dakika boyunca buluta
    # yedek yükler; sunucu her iki veri paketine bir onay gönderir.
    packets = normal_minutes(rng, NAS_MAC, NAS_IP, 5, 25, 443)

    data = frame(NAS_MAC, CLOUD_IP) / IP(src=NAS_IP, dst=CLOUD_IP)
    data = data / TCP(sport=52000, dport=443, flags="PA") / Raw(b"x" * 1200)
    ack = frame(ROUTER_MAC, NAS_IP) / IP(src=CLOUD_IP, dst=NAS_IP)
    ack = ack / TCP(sport=443, dport=52000, flags="A")

    data_times = [LEARNED_AT + index * 0.04 for index in range(1500)]
    ack_times = [time + 0.005 for time in data_times[1::2]]

    upload = repeat(data, data_times) + repeat(ack, ack_times)

    return packets + sorted(upload, key=lambda packet: packet.time)


SCENARIOS = [
    Scenario("nmap-syn-scan", "nmap SYN scan (-sS, default timing)", "attack",
             "1,000 TCP ports on one device in about 2 seconds",
             "PORT_SCAN", ATTACKER_IP, build_nmap_default_scan),
    Scenario("nmap-polite-scan", "nmap slow SYN scan (-T2)", "attack",
             "200 TCP ports, one every 0.4 seconds",
             "PORT_SCAN", ATTACKER_IP, build_nmap_polite_scan),
    Scenario("nmap-sneaky-scan", "nmap very slow SYN scan (-T1)", "attack",
             "60 TCP ports, one every 15 seconds",
             "PORT_SCAN", ATTACKER_IP, build_nmap_sneaky_scan),
    Scenario("nmap-udp-scan", "nmap UDP scan (-sU)", "attack",
             "38 common UDP ports on one device in 2 seconds",
             "UDP_SCAN", ATTACKER_IP, build_nmap_udp_scan),
    Scenario("syn-flood", "SYN flood from one source (hping3 --flood)", "attack",
             "2,000 SYN packets to port 80 in 1 second",
             "SYN_FLOOD", ATTACKER_IP, build_syn_flood),
    Scenario("spoofed-syn-flood", "SYN flood with spoofed sources (--rand-source)", "attack",
             "2,000 SYN packets, each from a different fake address",
             "SYN_FLOOD", None, build_spoofed_syn_flood),
    Scenario("ping-flood", "ICMP ping flood (ping -f)", "attack",
             "1,000 echo requests in 5 seconds; the victim replies",
             "ICMP_FLOOD", ATTACKER_IP, build_ping_flood),
    Scenario("arp-spoofing", "ARP spoofing of the router (arpspoof)", "attack",
             "The router's IP is announced with the attacker's MAC every 2 seconds",
             "ARP_SPOOFING", ROUTER_IP, build_arp_spoofing),
    Scenario("ndp-spoofing", "IPv6 neighbor spoofing of the router (parasite6-like)",
             "attack",
             "The router's IPv6 address is announced with the attacker's MAC every 2 seconds",
             "NDP_SPOOFING", ROUTER_IPV6, build_ndp_spoofing),
    Scenario("dns-tunnel", "DNS tunnel / data exfiltration (iodine-like)", "attack",
             "50 DNS queries per second with long random names",
             "HIGH_DNS_TRAFFIC", TV_IP, build_dns_tunnel),
    Scenario("arp-ping-sweep", "Host discovery on the local network (nmap -sn)", "attack",
             "ARP requests for all 253 addresses of 192.168.1.0/24 in 1 second",
             "NETWORK_SWEEP", ATTACKER_IP, build_arp_ping_sweep),
    Scenario("icmp-ping-sweep", "Ping sweep of another subnet (fping -g)", "attack",
             "Echo requests to 254 addresses of 10.20.0.0/24, one every 10 ms",
             "NETWORK_SWEEP", ATTACKER_IP, build_icmp_ping_sweep),
    Scenario("smb-worm", "Worm spreading over SMB (WannaCry-like)", "attack",
             "TCP SYN to port 445 on 100 local addresses in 10 seconds",
             "NETWORK_SWEEP", VICTIM_IP, build_smb_worm),
    Scenario("slow-arp-sweep", "Very slow host discovery", "attack",
             "One ARP request every 3 seconds for 3 minutes",
             "NETWORK_SWEEP", ATTACKER_IP, build_slow_arp_sweep),
    Scenario("iot-botnet-flood", "Security camera joins a botnet (Mirai-like)", "attack",
             "65 minutes of normal traffic, then 3,000 unanswered UDP packets per minute",
             "TRAFFIC_ANOMALY", CAMERA_IP, build_iot_botnet_flood, attack_start=LEARNED_AT),
    Scenario("web-browsing", "Opening 12 websites", "benign",
             "DNS lookups and 48 HTTPS / HTTP connections in 10 seconds",
             None, None, build_web_browsing),
    Scenario("quic-video", "Video streaming over QUIC (HTTP/3)", "benign",
             "3,000 UDP packets on port 443 in 9 seconds",
             None, None, build_quic_video),
    Scenario("windows-startup", "Windows PC joining the network", "benign",
             "DHCP, DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR and SMB",
             None, None, build_windows_startup),
    Scenario("pihole-peak", "Pi-hole forwarding queries at a busy hour", "benign",
             "15 DNS queries per second for 20 seconds",
             None, None, build_pihole_peak),
    Scenario("pihole-peak-trusted", "Same Pi-hole, trusted for DNS traffic only", "benign",
             "15 DNS queries per second for 20 seconds",
             None, None, build_pihole_peak, trusted_ips=(f"{PIHOLE_IP} dns",)),
    Scenario("bittorrent", "BitTorrent client connecting to peers", "benign",
             "40 peers, each on its own random port, in 10 seconds",
             None, None, build_bittorrent),
    Scenario("uptime-monitor", "Uptime monitor pinging the router", "benign",
             "One ping per second for a minute",
             None, None, build_uptime_monitor),
    Scenario("dhcp-reuse", "DHCP gives a used IP to a new device", "benign",
             "Same IP, different MAC, 20 minutes later",
             None, None, build_dhcp_address_reuse),
    Scenario("speed-test", "Internet speed test", "benign",
             "32 parallel connections and heavy download in 2 seconds",
             None, None, build_speed_test),
    Scenario("router-arp-refresh", "Router refreshing 35 devices with ARP", "benign",
             "Each device asked about once a minute for 3 minutes",
             None, None, build_router_arp_refresh),
    Scenario("smart-home-hub", "Smart home hub polling 15 devices", "benign",
             "HTTP connection to each device every 30 seconds",
             None, None, build_smart_home_hub),
    Scenario("game-download", "Laptop downloads a large game update", "benign",
             "65 minutes of normal use, then 2,400 packets in, 1,200 out in a minute",
             None, None, build_game_download),
    Scenario("cloud-backup", "NAS uploads a backup to the cloud", "benign",
             "A quiet hour, then 1,500 packets out, 750 in within a minute",
             None, None, build_cloud_backup),
    Scenario("ipv6-neighbor-refresh", "Router and 35 devices refreshing IPv6 neighbors",
             "benign", "Each asks the other about once a minute for 3 minutes",
             None, None, build_ipv6_neighbor_refresh),
]  # fmt: skip


# --- Hepsi aynı anda ---------------------------------------------------------
#
# Yukarıdaki senaryolar tek başına oynatılır. Gerçek bir ağda kurallar
# her şeyi aynı anda görür: aynı dizüstü bilgisayar hem web'de gezinir
# hem video izler, aynı saatte güncelleme indirir. Bu bölüm bütün normal
# trafiği tek bir zaman çizgisinde birleştirir ve her saldırıyı bu
# gürültünün içine yerleştirir.

# Önerilen ayarla: Pi-hole yalnızca DNS kuralı için güvenilir.
BACKGROUND = [
    scenario
    for scenario in SCENARIOS
    if scenario.kind == "benign" and scenario.key != "pihole-peak"
]

BACKGROUND_TRUSTED = tuple(
    sorted({entry for scenario in BACKGROUND for entry in scenario.trusted_ips})
)


def merge_scenarios(scenarios: list[Scenario], rng: random.Random) -> list[Packet]:
    """Senaryoların paketlerini zaman sırasına göre birleştirir."""

    packets: list[Packet] = []

    for scenario in scenarios:
        # Her senaryo kendi tohumuyla üretilir; sıra değişse de aynı paketler.
        packets.extend(scenario.build(random.Random(rng.random())))

    return sorted(packets, key=lambda packet: float(packet.time))


def build_busy_home(rng: random.Random) -> list[Packet]:
    return merge_scenarios(BACKGROUND, rng)


BUSY_HOME = Scenario(
    "busy-home",
    "Every normal scenario at once",
    "benign",
    f"{len(BACKGROUND)} normal scenarios on one timeline, the Pi-hole trusted for DNS",
    None,
    None,
    build_busy_home,
    trusted_ips=BACKGROUND_TRUSTED,
)


def in_busy_home(attack: Scenario) -> Scenario:
    """Saldırıyı bütün normal trafiğin içine yerleştirir."""

    return Scenario(
        f"{attack.key}-in-busy-home",
        attack.name,
        "attack",
        attack.description,
        attack.expected_alert,
        attack.expected_source,
        lambda rng: merge_scenarios([*BACKGROUND, attack], rng),
        trusted_ips=tuple(sorted({*BACKGROUND_TRUSTED, *attack.trusted_ips})),
        attack_start=attack.attack_start,
    )


MIXED_SCENARIOS = [
    BUSY_HOME,
    *(in_busy_home(scenario) for scenario in SCENARIOS if scenario.kind == "attack"),
]
