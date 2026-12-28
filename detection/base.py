"""
Dedektörün ortak kısmı: eşikler, durum, ayarlar, güvenilir cihazlar
ve uyarı oluşturma (tekrar süresiyle). Kurallar scans.py, volume.py
ve arp.py'de bu sınıftan türeyen sınıflardadır.
"""

import os
from collections import defaultdict, deque
from collections.abc import Callable, Iterable
from datetime import datetime
from time import time
from typing import Any

from baseline import TrafficBaseline
from detection.helpers import is_local_unicast
from logger import get_logger
from trusted_devices import (
    ALL_TRUSTED_GROUPS,
    RULE_GROUP_OF_ALERT,
    format_trusted_devices,
)

# Günlük kayıtları eskisi gibi "netwatch.detector" adıyla görünür.
logger = get_logger("detector")

# Bir güvenlik uyarısı: alert_type, severity, message, source_ip.
Alert = dict[str, Any]


class DetectorBase:
    """Kuralların paylaştığı eşikler, durum ve yardımcılar."""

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

        # IPv4 (ARP) veya IPv6 (NDP) adresi -> (MAC adresi, son görülme)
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

    def hear_from(self, ip_value: str | None, current_time: float) -> None:
        """Yerel adresten paket geldiğini kaydeder (yavaş ağ taraması için)."""

        if ip_value and is_local_unicast(ip_value):
            self.last_heard[ip_value] = current_time
