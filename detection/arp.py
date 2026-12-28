"""
Adres kuralları: aynı IP için farklı MAC (IPv4'te ARP, IPv6'da komşu
keşfi / NDP spoofing) ve ağ taramasında yoklama sayılan ARP istekleri.
"""

from time import time

from detection.base import Alert
from detection.scans import ScanRules


class ArpRules(ScanRules):
    """ARP istekleri ve cevapları. ARP isteği ağ taramasında yoklama sayılır."""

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

        return self.check_address_owner(
            "ARP_SPOOFING", "ARP spoofing", ip_value, mac_address, current_time
        )

    def analyze_neighbor_advertisement(
        self,
        ip_value: str,
        mac_address: str,
        override: bool,
        current_time: float | None = None,
    ) -> Alert | None:
        """
        IPv6 komşu duyurusundaki (NDP) IP-MAC eşleşmesini kontrol eder.

        ARP yanıtının IPv6 karşılığıdır. "Override" işareti olmayan
        duyurular (ör. vekil veya anycast cevapları) alıcıların bildiği
        adresi değiştirmez; bu yüzden sayılmaz.
        """

        if not override or not ip_value or not mac_address:
            return None

        return self.check_address_owner(
            "NDP_SPOOFING",
            "IPv6 neighbor (NDP) spoofing",
            ip_value,
            mac_address,
            time() if current_time is None else current_time,
        )

    def check_address_owner(
        self,
        alert_type: str,
        label: str,
        ip_value: str,
        mac_address: str,
        current_time: float,
    ) -> Alert | None:
        """Adres kısa süre önce başka bir MAC ile duyurulduysa uyarı verir."""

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

        if not self.can_create_alert(alert_type, ip_value, current_time):
            return None

        return self.create_alert(
            alert_type=alert_type,
            severity="HIGH",
            message=(
                f"Possible {label} detected. "
                f"{ip_value} changed from MAC "
                f"{previous_mac} to {mac_address}."
            ),
            source_ip=ip_value,
        )
