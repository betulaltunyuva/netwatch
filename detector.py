import ipaddress
import os
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from datetime import datetime
from functools import lru_cache
from time import time
from typing import Any

from baseline import TrafficBaseline
from logger import get_logger

logger = get_logger(__name__)


# Bir güvenlik uyarısı: alert_type, severity, message, source_ip.
Alert = dict[str, Any]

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


class ThreatDetector:
    """
    Ağ paketlerini inceleyerek şüpheli etkinlikleri tespit eder.
    """

    # Port taraması ayarları.
    PORT_SCAN_WINDOW = 10
    PORT_SCAN_PORT_LIMIT = 15

    # SYN Flood ayarları.
    SYN_FLOOD_WINDOW = 5
    SYN_FLOOD_PACKET_LIMIT = 100

    # ICMP Flood ayarları.
    ICMP_FLOOD_WINDOW = 10
    ICMP_FLOOD_PACKET_LIMIT = 50

    # Yoğun DNS trafiği ayarları.
    DNS_TRAFFIC_WINDOW = 10
    DNS_PACKET_LIMIT = 100

    # Sahte kaynaklı SYN flood: aynı servise gelen SYN
    # paketleri en az bu kadar farklı adresten gelmelidir.
    # Böylece tek kaynaklı flood iki kez bildirilmez.
    SYN_FLOOD_MIN_SOURCES = 20

    # UDP port taraması ayarları. Yalnızca aynı hedef cihazın
    # iyi bilinen portları (1-1023) sayılır; böylece DNS gibi
    # servislerin geçici portlara verdiği cevaplar alarm üretmez.
    UDP_SCAN_WINDOW = 10
    UDP_SCAN_PORT_LIMIT = 10
    UDP_SCAN_MAX_PORT = 1023

    # Ağ taraması (network sweep): bir kaynağın kısa sürede
    # yokladığı farklı yerel cihaz sayısı. Yoklama: ARP isteği,
    # ping isteği, TCP SYN veya servis portuna (1-1023) UDP.
    # Cevaplar ve internet adresleri sayılmaz; böylece birçok
    # siteye bağlanan bir tarayıcı tarama gibi görünmez.
    SWEEP_WINDOW = 15
    SWEEP_HOST_LIMIT = 20

    # Yavaş taramalar (ör. nmap -T1, --scan-delay): kısa
    # pencereye sığmayan taramalar için uzun pencereli ikinci
    # kontrol. Yavaş ağ taramasında yalnızca cevap vermeyen
    # adresler sayılır; modemin cihazları düzenli olarak ARP
    # ile yoklaması bu yüzden tarama sayılmaz (cihazlar cevap
    # verir), boş adresleri deneyen tarama ise sayılır.
    SLOW_SCAN_WINDOW = 900
    SLOW_SCAN_PORT_LIMIT = 30
    SLOW_SWEEP_WINDOW = 600
    SLOW_SWEEP_HOST_LIMIT = 30

    # Olağandışı trafik (öğrenen tespit, baseline.py): her yerel
    # cihazın dakikalık paket sayısı öğrenilir. Öğrenme süresi
    # dolunca bir dakikadaki paket sayısı hem alışılmışın
    # ANOMALY_MULTIPLIER katını hem de ANOMALY_MIN_PACKETS
    # değerini (ve ortalamanın 4 standart sapma üstünü) aşarsa
    # ve paketlerin çoğuna cevap gelmezse uyarı verilir.
    ANOMALY_LEARNING_MINUTES = 60
    ANOMALY_MULTIPLIER = 5
    ANOMALY_MIN_PACKETS = 1000

    # Aynı uyarının tekrar oluşturulması için
    # geçmesi gereken süre.
    ALERT_COOLDOWN = 30

    # Aynı IP adresi için farklı bir MAC adresi bu süre
    # içinde görülürse ARP spoofing şüphesi oluşur.
    # Daha uzun aralıklar normal IP değişimi (DHCP) sayılır.
    ARP_SPOOF_WINDOW = 300

    # Eski IP kayıtlarının kaç saniyede bir
    # bellekten temizleneceğini belirler.
    STATE_CLEANUP_INTERVAL = 60

    # Ortam değişkeniyle değiştirilebilen eşikler.
    # Örnek: NETWATCH_PORT_SCAN_PORT_LIMIT=25
    CONFIGURABLE_SETTINGS = (
        "PORT_SCAN_WINDOW",
        "PORT_SCAN_PORT_LIMIT",
        "SYN_FLOOD_WINDOW",
        "SYN_FLOOD_PACKET_LIMIT",
        "ICMP_FLOOD_WINDOW",
        "ICMP_FLOOD_PACKET_LIMIT",
        "DNS_TRAFFIC_WINDOW",
        "DNS_PACKET_LIMIT",
        "UDP_SCAN_WINDOW",
        "UDP_SCAN_PORT_LIMIT",
        "SWEEP_WINDOW",
        "SWEEP_HOST_LIMIT",
        "SLOW_SCAN_WINDOW",
        "SLOW_SCAN_PORT_LIMIT",
        "SLOW_SWEEP_WINDOW",
        "SLOW_SWEEP_HOST_LIMIT",
        "ANOMALY_LEARNING_MINUTES",
        "ANOMALY_MULTIPLIER",
        "ANOMALY_MIN_PACKETS",
        "ALERT_COOLDOWN",
        "ARP_SPOOF_WINDOW",
    )

    def __init__(self) -> None:
        self.load_settings_from_environment()

        # (kaynak IP, hedef IP) çiftinin denediği TCP portları.
        # Hedef ayrı tutulur; birçok farklı sunucuya bağlanan
        # bir program (ör. torrent) tarama sayılmaz.
        self.port_attempts: defaultdict[
            tuple[str, str | None], deque[tuple[float, int]]
        ] = defaultdict(deque)

        # (kaynak IP, hedef IP, hedef port) için SYN zamanları.
        # Port ayrı tutulur; birçok portu deneyen bir tarama
        # aynı zamanda flood sayılmaz.
        self.syn_packets: defaultdict[
            tuple[str, str | None, int | None], deque[float]
        ] = defaultdict(deque)

        # (hedef IP, hedef port) için (zaman, kaynak IP).
        # Her paketi farklı sahte adresten gelen flood'u bulur.
        self.syn_targets: defaultdict[
            tuple[str | None, int | None], deque[tuple[float, str]]
        ] = defaultdict(deque)

        # (kaynak IP, hedef IP) için ICMP isteklerinin zamanları.
        # Hedef ayrı tutulur; birçok cihazı birer kez pingleyen
        # tarama flood sayılmaz (ağ taraması kuralı onu bulur).
        self.icmp_packets: defaultdict[tuple[str, str | None], deque[float]] = (
            defaultdict(deque)
        )

        # Kaynak IP adreslerinin gönderdiği
        # DNS paketlerinin zamanlarını tutar.
        self.dns_packets: defaultdict[str, deque[float]] = defaultdict(deque)

        # (kaynak IP, hedef IP) çiftinin denediği UDP portları.
        self.udp_attempts: defaultdict[
            tuple[str, str | None], deque[tuple[float, int]]
        ] = defaultdict(deque)

        # En son oluşturulan uyarıların zamanlarını tutar.
        self.last_alert_times: dict[tuple[str, str | None], float] = {}

        # Kaynak IP -> (zaman, yoklanan yerel cihaz, yoklama türü).
        self.sweep_probes: defaultdict[str, deque[tuple[float, str, str]]] = (
            defaultdict(deque)
        )

        # Yavaş taramalar: her port veya adres için yalnızca son
        # deneme zamanı tutulur; bellek pencere uzunluğuyla büyümez.
        # (kaynak IP, hedef IP) -> {port: son deneme}
        self.slow_port_attempts: dict[tuple[str, str | None], dict[int, float]] = {}
        # kaynak IP -> {yoklanan yerel adres: son yoklama}
        self.slow_sweep_probes: dict[str, dict[str, float]] = {}
        # Yerel adres -> bu adresten son paket zamanı. Yoklanan
        # adresin cevap verip vermediği buna bakılarak anlaşılır.
        self.last_heard: dict[str, float] = {}

        # Güvenilir cihazlar: adres -> muaf olduğu kural grupları.
        # ARP spoofing kontrolü bunlar için de yapılır.
        self.trusted_devices: dict[str, frozenset[str]] = {}

        # IP adresi -> (MAC adresi, son görülme zamanı)
        self.arp_table: dict[str, tuple[str, float]] = {}

        # Cihaz başına öğrenilmiş normal trafik.
        self.baseline = TrafficBaseline()

        self.last_state_cleanup = time()

    @property
    def trusted_ips(self) -> set[str]:
        """Bir veya daha fazla kuraldan muaf tutulan adresler."""

        return set(self.trusted_devices)

    @trusted_ips.setter
    def trusted_ips(self, addresses: Iterable[str]) -> None:
        """Adresleri bütün kurallardan muaf tutar (eski kullanım)."""

        self.trusted_devices = {address: ALL_TRUSTED_GROUPS for address in addresses}

    def trusted_entries(self) -> list[str]:
        """Güvenilir cihazlar "192.168.1.2 dns" biçiminde, adrese göre sıralı."""

        return format_trusted_devices(self.trusted_devices)

    def is_trusted(self, ip_value: str | None, alert_type: str) -> bool:
        """Cihaz bu uyarı türünün kural grubundan muaf mı?"""

        groups = self.trusted_devices.get(ip_value or "")

        if not groups:
            return False

        group = RULE_GROUP_OF_ALERT.get(alert_type)

        return group is not None and group in groups

    def get_settings(self) -> dict[str, Any]:
        """
        Değiştirilebilir eşikleri ve güvenilir cihazları döndürür.
        Ayrı süreçteki dedektöre göndermek için kullanılır.
        """

        settings = {name: getattr(self, name) for name in self.CONFIGURABLE_SETTINGS}
        settings["trusted_ips"] = self.trusted_entries()

        return settings

    def reset_settings(self) -> None:
        """
        Eşikleri varsayılan değerlere, ardından varsa
        ortam değişkenlerindeki değerlere döndürür.
        """

        for setting_name in self.CONFIGURABLE_SETTINGS:
            setattr(self, setting_name, getattr(type(self), setting_name))

        self.load_settings_from_environment()

    def load_settings_from_environment(self) -> None:
        """
        NETWATCH_<AYAR_ADI> ortam değişkenlerinde
        verilen pozitif tam sayıları eşik olarak kullanır.
        """

        for setting_name in self.CONFIGURABLE_SETTINGS:
            environment_name = f"NETWATCH_{setting_name}"
            raw_value = os.environ.get(environment_name)

            if raw_value is None:
                continue

            try:
                value = int(raw_value)

            except ValueError:
                value = 0

            if value <= 0:
                logger.warning(
                    "Ignoring invalid %s value: %r", environment_name, raw_value
                )

                continue

            setattr(self, setting_name, value)

    def cleanup_inactive_sources(self, current_time: float) -> None:
        """
        Zaman penceresi dolmuş IP adreslerini
        bellekten siler.

        Bu temizlik yapılmazsa çok sayıda farklı
        IP adresi gören uzun çalışan bir uygulamada
        bellek kullanımı sürekli artar.
        """

        # Her sözlük farklı anahtar ve olay tipi tutar; burada yalnızca
        # son olayın zamanına bakılır.
        tracked_events: tuple[
            tuple[dict[Any, deque[Any]], float, Callable[[Any], float]], ...
        ] = (
            (self.port_attempts, self.PORT_SCAN_WINDOW, lambda event: event[0]),
            (self.syn_packets, self.SYN_FLOOD_WINDOW, lambda event: event),
            (self.syn_targets, self.SYN_FLOOD_WINDOW, lambda event: event[0]),
            (self.icmp_packets, self.ICMP_FLOOD_WINDOW, lambda event: event),
            (self.dns_packets, self.DNS_TRAFFIC_WINDOW, lambda event: event),
            (self.udp_attempts, self.UDP_SCAN_WINDOW, lambda event: event[0]),
            (self.sweep_probes, self.SWEEP_WINDOW, lambda event: event[0]),
        )

        for events_by_ip, window, get_time in tracked_events:
            minimum_time = current_time - window

            inactive_ips = [
                source_ip
                for source_ip, event_queue in events_by_ip.items()
                if (not event_queue or get_time(event_queue[-1]) < minimum_time)
            ]

            for source_ip in inactive_ips:
                del events_by_ip[source_ip]

        # Yavaş tarama kayıtları {anahtar: zaman} sözlükleridir.
        slow_events: tuple[tuple[dict[Any, Any], float], ...] = (
            (self.slow_port_attempts, self.SLOW_SCAN_WINDOW),
            (self.slow_sweep_probes, self.SLOW_SWEEP_WINDOW),
        )

        for events_by_key, window in slow_events:
            minimum_time = current_time - window

            for key in list(events_by_key):
                recent = {
                    item: seen
                    for item, seen in events_by_key[key].items()
                    if seen >= minimum_time
                }

                if recent:
                    events_by_key[key] = recent
                else:
                    del events_by_key[key]

        heard_since = current_time - max(self.SLOW_SWEEP_WINDOW, self.SWEEP_WINDOW)

        for ip_value in [
            ip_value
            for ip_value, heard_time in self.last_heard.items()
            if heard_time < heard_since
        ]:
            del self.last_heard[ip_value]

        expired_alerts = [
            alert_key
            for alert_key, alert_time in self.last_alert_times.items()
            if current_time - alert_time >= self.ALERT_COOLDOWN
        ]

        for alert_key in expired_alerts:
            del self.last_alert_times[alert_key]

        expired_arp_entries = [
            ip_value
            for ip_value, (_, seen_time) in self.arp_table.items()
            if current_time - seen_time >= self.ARP_SPOOF_WINDOW
        ]

        for ip_value in expired_arp_entries:
            del self.arp_table[ip_value]

        self.last_state_cleanup = current_time

    def remove_old_times(
        self, event_queue: deque[float], current_time: float, window: float
    ) -> None:
        """
        Belirlenen zaman aralığının dışında kalan
        eski olayları listeden siler.
        """

        minimum_time = current_time - window

        while event_queue and event_queue[0] < minimum_time:
            event_queue.popleft()

    def remove_old_port_attempts(
        self, event_queue: deque[tuple[float, Any]], current_time: float, window: float
    ) -> None:
        """
        Eski port bağlantı denemelerini listeden siler.
        """

        minimum_time = current_time - window

        while event_queue and event_queue[0][0] < minimum_time:
            event_queue.popleft()

    def can_create_alert(
        self, alert_type: str, source_ip: str | None, current_time: float
    ) -> bool:
        """
        Aynı uyarının çok kısa sürede tekrar tekrar
        oluşturulmasını engeller.
        """

        alert_key = (alert_type, source_ip)

        last_alert_time = self.last_alert_times.get(alert_key)

        if last_alert_time is not None:
            passed_time = current_time - last_alert_time

            if passed_time < self.ALERT_COOLDOWN:
                return False

        self.last_alert_times[alert_key] = current_time

        return True

    def create_alert(
        self, alert_type: str, severity: str, message: str, source_ip: str | None
    ) -> Alert:
        """
        Standart uyarı sözlüğü oluşturur.
        """

        return {
            "alert_type": alert_type,
            "severity": severity,
            "message": message,
            "source_ip": source_ip,
            "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def detect_port_scan(
        self,
        source_ip: str,
        destination_port: int | None,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinin kısa sürede aynı cihazın çok sayıda
        farklı portuna SYN paketi gönderip göndermediğini kontrol eder.
        """

        if destination_port is None:
            return None

        # Yalnızca SYN içeren ancak ACK içermeyen
        # TCP paketlerini kontrol eder.
        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet:
            return None

        attempts = self.port_attempts[(source_ip, destination_ip)]

        attempts.append((current_time, destination_port))

        self.remove_old_port_attempts(attempts, current_time, self.PORT_SCAN_WINDOW)

        unique_ports = {port for _, port in attempts}
        pair = (source_ip, destination_ip)

        if len(unique_ports) >= self.PORT_SCAN_PORT_LIMIT:
            # Hızlı tarama zaten bulundu; yavaş kontrol aynı
            # taramayı ikinci kez saymaz.
            self.slow_port_attempts.pop(pair, None)

            if self.can_create_alert("PORT_SCAN", source_ip, current_time):
                return self.create_alert(
                    alert_type="PORT_SCAN",
                    severity="HIGH",
                    message=(
                        "Possible port scan detected from "
                        f"{source_ip}. "
                        f"{len(unique_ports)} different ports "
                        f"{describe_target(destination_ip)}were targeted within "
                        f"{self.PORT_SCAN_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

            return None

        return self.detect_slow_port_scan(
            source_ip, destination_ip, destination_port, current_time
        )

    def detect_slow_port_scan(
        self,
        source_ip: str,
        destination_ip: str | None,
        destination_port: int,
        current_time: float,
    ) -> Alert | None:
        """
        Kısa pencereye sığmayan yavaş port taramasını bulur
        (ör. nmap -T1: 15 saniyede bir port).
        """

        pair = (source_ip, destination_ip)
        ports = self.slow_port_attempts.setdefault(pair, {})
        ports[destination_port] = current_time

        if len(ports) < self.SLOW_SCAN_PORT_LIMIT:
            return None

        minimum_time = current_time - self.SLOW_SCAN_WINDOW

        for port in [port for port, seen in ports.items() if seen < minimum_time]:
            del ports[port]

        if len(ports) < self.SLOW_SCAN_PORT_LIMIT:
            return None

        # Sayaç sıfırlanır; tarama sürdükçe her 30 saniyede bir
        # yeni uyarı yerine yeni bir 30 portta bir uyarı verilir.
        count = len(ports)
        first_attempt = min(ports.values())
        del self.slow_port_attempts[pair]

        if not self.can_create_alert("PORT_SCAN", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="PORT_SCAN",
            severity="MEDIUM",
            message=(
                f"Possible slow port scan detected from {source_ip}. "
                f"{count} different ports {describe_target(destination_ip)}"
                f"were targeted within {describe_duration(current_time - first_attempt)}, "
                "too slowly for the normal port scan rule."
            ),
            source_ip=source_ip,
        )

    def detect_syn_flood(
        self,
        source_ip: str,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None = None,
        destination_port: int | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinden aynı servise kısa sürede çok fazla
        SYN paketi gelip gelmediğini kontrol eder.
        """

        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet:
            return None

        syn_events = self.syn_packets[(source_ip, destination_ip, destination_port)]

        syn_events.append(current_time)

        self.remove_old_times(syn_events, current_time, self.SYN_FLOOD_WINDOW)

        if len(syn_events) >= self.SYN_FLOOD_PACKET_LIMIT:
            if self.can_create_alert("SYN_FLOOD", source_ip, current_time):
                return self.create_alert(
                    alert_type="SYN_FLOOD",
                    severity="CRITICAL",
                    message=(
                        "Possible SYN Flood detected from "
                        f"{source_ip}. "
                        f"{len(syn_events)} SYN packets "
                        f"{describe_target(destination_ip, destination_port)}"
                        f"were observed within "
                        f"{self.SYN_FLOOD_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_spoofed_syn_flood(
        self,
        source_ip: str,
        tcp_flags: str,
        current_time: float,
        destination_ip: str | None,
        destination_port: int | None,
    ) -> Alert | None:
        """
        Aynı servise kısa sürede çok sayıda farklı adresten
        SYN paketi gelip gelmediğini kontrol eder.

        Kaynak adresler sahte olabileceği için uyarının
        kaynak IP alanı boş bırakılır; hedef mesajda yazar.
        """

        is_syn_packet = "S" in tcp_flags and "A" not in tcp_flags

        if not is_syn_packet or destination_ip is None:
            return None

        target_events = self.syn_targets[(destination_ip, destination_port)]

        target_events.append((current_time, source_ip))

        self.remove_old_port_attempts(
            target_events, current_time, self.SYN_FLOOD_WINDOW
        )

        if len(target_events) < self.SYN_FLOOD_PACKET_LIMIT:
            return None

        sources = {source for _, source in target_events}

        if len(sources) < self.SYN_FLOOD_MIN_SOURCES:
            return None

        target = describe_target(destination_ip, destination_port).strip()

        if not self.can_create_alert("SYN_FLOOD", target, current_time):
            return None

        return self.create_alert(
            alert_type="SYN_FLOOD",
            severity="CRITICAL",
            message=(
                f"Possible SYN Flood {target}. "
                f"{len(target_events)} SYN packets from {len(sources)} "
                f"different addresses were observed within "
                f"{self.SYN_FLOOD_WINDOW} seconds. "
                "The source addresses may be spoofed."
            ),
            source_ip=None,
        )

    def detect_icmp_flood(
        self,
        source_ip: str,
        current_time: float,
        icmp_response: bool = False,
        destination_ip: str | None = None,
    ) -> Alert | None:
        """
        Bir IP adresinden aynı cihaza kısa sürede çok fazla
        ICMP paketi gönderilip gönderilmediğini kontrol eder.

        Ping cevapları ve hata mesajları sayılmaz; aksi
        halde saldırıya cevap veren cihaz da saldırgan
        gibi görünür.
        """

        if icmp_response:
            return None

        icmp_events = self.icmp_packets[(source_ip, destination_ip)]

        icmp_events.append(current_time)

        self.remove_old_times(icmp_events, current_time, self.ICMP_FLOOD_WINDOW)

        if len(icmp_events) >= self.ICMP_FLOOD_PACKET_LIMIT:
            if self.can_create_alert("ICMP_FLOOD", source_ip, current_time):
                return self.create_alert(
                    alert_type="ICMP_FLOOD",
                    severity="HIGH",
                    message=(
                        "Possible ICMP Flood detected from "
                        f"{source_ip}. "
                        f"{len(icmp_events)} ICMP packets "
                        f"{describe_target(destination_ip)}were observed within "
                        f"{self.ICMP_FLOOD_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_dns_traffic(
        self, source_ip: str, destination_port: int | None, current_time: float
    ) -> Alert | None:
        """
        Bir IP adresinin kısa sürede çok fazla
        DNS paketi gönderip göndermediğini kontrol eder.
        """

        if destination_port != 53:
            return None

        dns_events = self.dns_packets[source_ip]

        dns_events.append(current_time)

        self.remove_old_times(dns_events, current_time, self.DNS_TRAFFIC_WINDOW)

        if len(dns_events) >= self.DNS_PACKET_LIMIT:
            if self.can_create_alert("HIGH_DNS_TRAFFIC", source_ip, current_time):
                return self.create_alert(
                    alert_type="HIGH_DNS_TRAFFIC",
                    severity="MEDIUM",
                    message=(
                        "Unusually high DNS traffic detected from "
                        f"{source_ip}. "
                        f"{len(dns_events)} DNS packets "
                        f"were observed within "
                        f"{self.DNS_TRAFFIC_WINDOW} seconds."
                    ),
                    source_ip=source_ip,
                )

        return None

    def detect_udp_scan(
        self,
        source_ip: str,
        destination_ip: str | None,
        destination_port: int | None,
        current_time: float,
    ) -> Alert | None:
        """
        Bir IP adresinin aynı cihazın çok sayıda farklı
        UDP servis portuna paket gönderip göndermediğini
        kontrol eder.
        """

        if (
            destination_ip is None
            or destination_port is None
            or not 1 <= destination_port <= self.UDP_SCAN_MAX_PORT
        ):
            return None

        attempts = self.udp_attempts[(source_ip, destination_ip)]

        attempts.append((current_time, destination_port))

        self.remove_old_port_attempts(attempts, current_time, self.UDP_SCAN_WINDOW)

        unique_ports = {port for _, port in attempts}

        if len(unique_ports) < self.UDP_SCAN_PORT_LIMIT:
            return None

        if not self.can_create_alert("UDP_SCAN", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="UDP_SCAN",
            severity="HIGH",
            message=(
                f"Possible UDP port scan detected from {source_ip}. "
                f"{len(unique_ports)} different UDP service ports on "
                f"{destination_ip} were targeted within "
                f"{self.UDP_SCAN_WINDOW} seconds."
            ),
            source_ip=source_ip,
        )

    def detect_network_sweep(
        self,
        source_ip: str,
        destination_ip: str | None,
        probe_type: str,
        current_time: float,
    ) -> Alert | None:
        """
        Bir kaynağın kısa sürede çok sayıda farklı yerel cihazı
        yoklayıp yoklamadığını kontrol eder (ör. nmap -sn, fping
        veya bir solucanın SMB portunu bütün ağda denemesi).

        Port taraması tek cihazın çok portuna, ağ taraması ise
        çok cihazın az sayıda portuna bakar.
        """

        if destination_ip is None or destination_ip == source_ip:
            return None

        if not is_local_unicast(destination_ip):
            return None

        probes = self.sweep_probes[source_ip]

        probes.append((current_time, destination_ip, probe_type))

        minimum_time = current_time - self.SWEEP_WINDOW

        while probes and probes[0][0] < minimum_time:
            probes.popleft()

        hosts = {host for _, host, _ in probes}

        if len(hosts) < self.SWEEP_HOST_LIMIT:
            return self.detect_slow_sweep(source_ip, destination_ip, current_time)

        # Hızlı tarama zaten bulundu; yavaş kontrol aynı
        # taramayı ikinci kez saymaz.
        self.slow_sweep_probes.pop(source_ip, None)

        if not self.can_create_alert("NETWORK_SWEEP", source_ip, current_time):
            return None

        probe_types = ", ".join(sorted({kind for _, _, kind in probes}))

        return self.create_alert(
            alert_type="NETWORK_SWEEP",
            severity="HIGH",
            message=(
                f"Possible network sweep detected from {source_ip}. "
                f"{len(hosts)} different local devices were probed "
                f"({probe_types}) within {self.SWEEP_WINDOW} seconds."
            ),
            source_ip=source_ip,
        )

    def detect_slow_sweep(
        self, source_ip: str, destination_ip: str, current_time: float
    ) -> Alert | None:
        """
        Kısa pencereye sığmayan yavaş ağ taramasını bulur. Yalnızca
        yoklandıktan sonra hiç paket göndermeyen (cevap vermeyen)
        adresler sayılır.
        """

        probes = self.slow_sweep_probes.setdefault(source_ip, {})
        probes[destination_ip] = current_time

        if len(probes) < self.SLOW_SWEEP_HOST_LIMIT:
            return None

        minimum_time = current_time - self.SLOW_SWEEP_WINDOW

        for host in [host for host, seen in probes.items() if seen < minimum_time]:
            del probes[host]

        # Son yoklamanın cevabı henüz gelmemiş olabilir; o adres
        # sayılmaz, cevap gelmezse sonraki yoklamada sayılır.
        unanswered = [
            host
            for host, probed_at in probes.items()
            if probed_at < current_time
            and self.last_heard.get(host, float("-inf")) < probed_at
        ]

        if len(unanswered) < self.SLOW_SWEEP_HOST_LIMIT:
            return None

        first_probe = min(probes[host] for host in unanswered)
        del self.slow_sweep_probes[source_ip]

        if not self.can_create_alert("NETWORK_SWEEP", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="NETWORK_SWEEP",
            severity="MEDIUM",
            message=(
                f"Possible slow network sweep detected from {source_ip}. "
                f"{len(unanswered)} local addresses that did not answer were probed "
                f"within {describe_duration(current_time - first_probe)}, "
                "too slowly for the normal network sweep rule."
            ),
            source_ip=source_ip,
        )

    def hear_from(self, ip_value: str | None, current_time: float) -> None:
        """Yerel adresten paket geldiğini kaydeder (yavaş ağ taraması için)."""

        if ip_value and is_local_unicast(ip_value):
            self.last_heard[ip_value] = current_time

    def analyze_arp_request(
        self, source_ip: str, target_ip: str, current_time: float | None = None
    ) -> Alert | None:
        """
        ARP isteğini (who-has) ağ taraması kuralına verir.

        Yerel ağda nmap -sn ve benzeri araçlar her adres için
        bir ARP isteği gönderir. Adres çakışması kontrolü
        (kaynak 0.0.0.0) ve kendini duyurma (kaynak = hedef)
        sayılmaz.
        """

        if current_time is None:
            current_time = time()

        self.hear_from(source_ip, current_time)

        if (
            not source_ip
            or not target_ip
            or source_ip in ("0.0.0.0", target_ip)
            or self.is_trusted(source_ip, "NETWORK_SWEEP")
        ):
            return None

        return self.detect_network_sweep(source_ip, target_ip, "ARP", current_time)

    def analyze_arp_reply(
        self, ip_value: str, mac_address: str, current_time: float | None = None
    ) -> Alert | None:
        """
        ARP yanıtındaki IP-MAC eşleşmesini kontrol eder.

        Aynı IP adresi kısa süre içinde farklı bir MAC
        adresiyle duyurulursa, biri ağ trafiğini kendi
        üzerine yönlendirmeye çalışıyor olabilir.
        """

        if not ip_value or not mac_address:
            return None

        if current_time is None:
            current_time = time()

        self.hear_from(ip_value, current_time)

        mac_address = str(mac_address).upper()

        previous_entry = self.arp_table.get(ip_value)

        self.arp_table[ip_value] = (mac_address, current_time)

        if previous_entry is None:
            return None

        previous_mac, previous_time = previous_entry

        if (
            previous_mac == mac_address
            or current_time - previous_time >= self.ARP_SPOOF_WINDOW
        ):
            return None

        if not self.can_create_alert("ARP_SPOOFING", ip_value, current_time):
            return None

        return self.create_alert(
            alert_type="ARP_SPOOFING",
            severity="HIGH",
            message=(
                "Possible ARP spoofing detected. "
                f"{ip_value} changed from MAC "
                f"{previous_mac} to {mac_address}."
            ),
            source_ip=ip_value,
        )

    def detect_traffic_anomaly(
        self, source_ip: str, current_time: float
    ) -> Alert | None:
        """
        Yerel bir cihaz bir dakikada alışılmışın çok üstünde
        paket gönderiyor mu? Cihazın öğrenilmiş trafiğine bakar.
        """

        if not is_local_unicast(source_ip):
            return None

        # Ayarlar sayfası eşikleri dedektörde değiştirir.
        self.baseline.learning_minutes = self.ANOMALY_LEARNING_MINUTES
        self.baseline.multiplier = self.ANOMALY_MULTIPLIER
        self.baseline.minimum_packets = self.ANOMALY_MIN_PACKETS

        anomaly = self.baseline.add_packet(source_ip, current_time)

        if anomaly is None:
            return None

        if not self.can_create_alert("TRAFFIC_ANOMALY", source_ip, current_time):
            return None

        return self.create_alert(
            alert_type="TRAFFIC_ANOMALY",
            severity="MEDIUM",
            message=(
                f"Unusual traffic volume from {source_ip}. "
                f"{anomaly.packets:,} packets were sent within a minute and "
                f"only {anomaly.received_packets:,} were received; "
                f"this device usually sends about "
                f"{anomaly.usual_packets:,.0f} packets in an active minute "
                f"(learned over {anomaly.learned_minutes:,} minutes)."
            ),
            source_ip=source_ip,
        )

    def analyze_packet(
        self,
        source_ip: str,
        protocol: str,
        destination_port: int | None = None,
        tcp_flags: str = "",
        destination_ip: str | None = None,
        current_time: float | None = None,
        icmp_response: bool = False,
    ) -> list[Alert]:
        """
        Bir paketi bütün saldırı kurallarına göre analiz eder.

        Bulunan uyarıları liste olarak döndürür.
        """

        # Kayıtlı trafik oynatılırken paketin kendi zamanı
        # verilir; verilmezse şu anki zaman kullanılır.
        if current_time is None:
            current_time = time()

        detected_alerts: list[Alert] = []

        if current_time - self.last_state_cleanup >= self.STATE_CLEANUP_INTERVAL:
            self.cleanup_inactive_sources(current_time)

        # Cevaplar alan cihazın profiline sayılır; güvenilir
        # cihazların gönderdiği cevaplar da buna dahildir.
        if destination_ip is not None and is_local_unicast(destination_ip):
            self.baseline.add_received(destination_ip, current_time)

        self.hear_from(source_ip, current_time)

        # Bütün kurallardan muaf cihaz için hiçbir kural çalışmaz
        # (öğrenme profili de tutulmaz). Yalnızca bazı kurallardan
        # muafsa kurallar çalışır, o gruplardaki uyarılar sonda atılır.
        trusted_groups = self.trusted_devices.get(source_ip)

        if trusted_groups is not None and trusted_groups >= ALL_TRUSTED_GROUPS:
            return detected_alerts

        anomaly_alert = self.detect_traffic_anomaly(source_ip, current_time)

        if anomaly_alert is not None:
            detected_alerts.append(anomaly_alert)

        if protocol == "TCP":
            port_scan_alert = self.detect_port_scan(
                source_ip=source_ip,
                destination_port=destination_port,
                tcp_flags=tcp_flags,
                current_time=current_time,
                destination_ip=destination_ip,
            )

            if port_scan_alert is not None:
                detected_alerts.append(port_scan_alert)

            if "S" in tcp_flags and "A" not in tcp_flags:
                sweep_alert = self.detect_network_sweep(
                    source_ip, destination_ip, "TCP SYN", current_time
                )

                if sweep_alert is not None:
                    detected_alerts.append(sweep_alert)

            for detect in (self.detect_syn_flood, self.detect_spoofed_syn_flood):
                syn_flood_alert = detect(
                    source_ip=source_ip,
                    tcp_flags=tcp_flags,
                    current_time=current_time,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                )

                if syn_flood_alert is not None:
                    detected_alerts.append(syn_flood_alert)

        elif protocol == "ICMP":
            icmp_flood_alert = self.detect_icmp_flood(
                source_ip=source_ip,
                current_time=current_time,
                icmp_response=icmp_response,
                destination_ip=destination_ip,
            )

            if icmp_flood_alert is not None:
                detected_alerts.append(icmp_flood_alert)

            if not icmp_response:
                sweep_alert = self.detect_network_sweep(
                    source_ip, destination_ip, "ICMP", current_time
                )

                if sweep_alert is not None:
                    detected_alerts.append(sweep_alert)

        elif protocol == "UDP":
            dns_alert = self.detect_dns_traffic(
                source_ip=source_ip,
                destination_port=destination_port,
                current_time=current_time,
            )

            if dns_alert is not None:
                detected_alerts.append(dns_alert)

            udp_scan_alert = self.detect_udp_scan(
                source_ip=source_ip,
                destination_ip=destination_ip,
                destination_port=destination_port,
                current_time=current_time,
            )

            if udp_scan_alert is not None:
                detected_alerts.append(udp_scan_alert)

            if destination_port is not None and 1 <= destination_port <= 1023:
                sweep_alert = self.detect_network_sweep(
                    source_ip, destination_ip, "UDP", current_time
                )

                if sweep_alert is not None:
                    detected_alerts.append(sweep_alert)

        if trusted_groups:
            detected_alerts = [
                alert
                for alert in detected_alerts
                if not self.is_trusted(source_ip, alert["alert_type"])
            ]

        return detected_alerts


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
