"""
Kural tabanlı tehdit tespiti.

ThreatDetector paketleri inceler ve şüpheli etkinlikler için uyarı
üretir. Kurallar detection/ paketinde gruplara ayrılmıştır; burada
birleştirilir ve analyze_packet() paketi ilgili kurallara dağıtır.
Güvenilir cihaz listesi trusted_devices.py'dedir.
"""

from time import time

from detection.arp import ArpRules
from detection.base import Alert
from detection.helpers import is_local_unicast
from detection.scans import ScanRules
from detection.volume import VolumeRules
from trusted_devices import (
    ALL_TRUSTED_GROUPS,
    format_trusted_devices,
    ip_sort_key,
    parse_trusted_devices,
)

__all__ = [
    "ALL_TRUSTED_GROUPS",
    "Alert",
    "ThreatDetector",
    "format_trusted_devices",
    "ip_sort_key",
    "parse_trusted_devices",
]


class ThreatDetector(ArpRules, ScanRules, VolumeRules):
    """
    Ağ paketlerini inceleyerek şüpheli etkinlikleri tespit eder.
    """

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
