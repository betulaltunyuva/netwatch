"""
Canlı paket yakalama.

NetworkMonitor paketleri Scapy ile yakalar, tespit kurallarına verir
ve sayaçları günceller. Kayıtların veritabanına yazılması ve durum
özeti capture/ paketindedir.
"""

from collections import Counter
from collections.abc import Mapping
from datetime import datetime
from time import time
from typing import Any

from capture.packets import (
    get_packet_time,
    is_icmp_packet,
    is_icmp_response,
    read_neighbor_advertisement,
)
from capture.records import RecordWriter
from capture.status import MonitorStatus
from detector import ThreatDetector, parse_trusted_devices
from device_identity import extract_hostnames
from domain_manager import get_period_start
from logger import get_logger

logger = get_logger(__name__)


try:
    # scapy.all bütün protokol katmanlarını yükler (paketlerin tam
    # çözümlenmesi için); sınıflar tanımlandıkları modüllerden alınır.
    import scapy.all  # noqa: F401
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.sendrecv import AsyncSniffer

    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR = None

except Exception as error:
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(error)


class NetworkMonitor(RecordWriter, MonitorStatus):
    """
    Ağ paketlerini arka planda yakalar.

    Paketleri analiz eder, veritabanına kaydeder,
    cihazları takip eder ve PCAP dışa aktarımı için
    ham paketleri bellekte tutar.
    """

    def start(self) -> bool:
        """Paket yakalamayı arka planda başlatır."""

        if self.running:
            return True

        if not SCAPY_AVAILABLE:
            self.activate_sample_mode(
                "Scapy could not be loaded. "
                "Live capture is unavailable. "
                f"Details: {SCAPY_IMPORT_ERROR or 'unknown error'}"
            )

            return False

        try:
            sniffer_options = {
                "prn": self.process_packet,
                "store": False,
            }

            if self.interface:
                sniffer_options["iface"] = self.interface

            self.sniffer = AsyncSniffer(**sniffer_options)

            self.sniffer.start()

            # AsyncSniffer hataları arka plandaki
            # thread içinde yakalar ve start() hata
            # vermez. Npcap eksikliği veya yetki hatası
            # gibi sorunları görmek için kısa süre bekler.
            # Thread hata ile durduysa join() hatayı fırlatır.
            self.sniffer.join(timeout=self.CAPTURE_STARTUP_CHECK)

            if not self.is_capture_thread_alive():
                raise RuntimeError("Packet capture thread stopped unexpectedly.")

            self.running = True
            self.sample_mode = False
            self.capture_error = None

            self.load_baselines()

            logger.info(
                "Live packet capture started on %s.",
                self.interface or "the default interface",
            )

            return True

        except Exception as error:
            self.running = False

            self.activate_sample_mode(f"Packet capture could not be started: {error}")

            logger.exception("Packet capture could not be started")

            return False

    def activate_sample_mode(self, reason: str) -> None:
        """
        Canlı paket yakalama çalışmadığında
        güvenli örnek verileri gösterir.
        """

        sample_packets: list[dict[str, Any]] = []

        for index in range(48):
            protocol = "TCP" if index < 6 else "UDP"

            source_ip = f"192.168.1.{(index % 5) + 2}"

            destination_ip = "8.8.8.8" if protocol == "UDP" else "93.184.216.34"

            destination_port = 53 if protocol == "UDP" else 443

            sample_packets.append(
                {
                    "time": "--:--:--",
                    "source": source_ip,
                    "destination": destination_ip,
                    "protocol": protocol,
                    "length": 60 + (index % 8) * 12,
                    "destination_port": destination_port,
                }
            )

        with self.lock:
            self.running = False
            self.sample_mode = True

            self.total_packets = len(sample_packets)

            self.tcp_packets = 6
            self.udp_packets = 42
            self.icmp_packets = 0

            self.source_counter = Counter(packet["source"] for packet in sample_packets)

            self.port_counter = Counter(
                packet["destination_port"] for packet in sample_packets
            )

            self.recent_packets.clear()

            for packet in sample_packets[-10:]:
                self.recent_packets.append(
                    {
                        "time": packet["time"],
                        "source": packet["source"],
                        "destination": packet["destination"],
                        "protocol": packet["protocol"],
                        "length": packet["length"],
                    }
                )

            # Gerçek sitelerle karışmasın diye yalnızca
            # örnek kullanım için ayrılmış alan adları kullanılır.
            self.recent_domains.clear()

            for index, (domain, source) in enumerate(
                (
                    ("example.com", "TLS"),
                    ("www.example.org", "DNS"),
                    ("example.net", "HTTP"),
                )
            ):
                self.recent_domains.append(
                    {
                        "time": "--:--:--",
                        "device": f"192.168.1.{index + 2}",
                        "domain": domain,
                        "source": source,
                    }
                )

            self.last_updated = datetime.now()

        self.capture_error = f"{reason} Sample data is displayed."

        logger.warning(self.capture_error)

    def stop(self) -> None:
        """Paket yakalamayı durdurur."""

        if self.sniffer is not None and self.running:
            try:
                self.sniffer.stop()

            except Exception:
                logger.exception("Packet capture could not be stopped correctly")

        self.running = False

        # Program kapanırken bekleyen kayıtları kaydeder.
        self.flush_database(force=True)

    def process_packet(self, packet: Any) -> None:
        """
        Yakalanan her ağ paketi için çalışır.

        Scapy, prn fonksiyonunda oluşan bir hatada
        yakalamayı tamamen durdurur. Bu yüzden tek bir
        bozuk paket yalnızca günlüğe yazılır ve atlanır.
        """

        self.last_packet_time = time()

        try:
            self.handle_packet(packet)

        except Exception:
            self.skipped_packets += 1

            logger.exception("Packet could not be processed and was skipped")

    def handle_packet(self, packet: Any) -> None:
        """Bir paketi analiz eder ve sayaçları günceller."""

        if packet.haslayer(ARP):
            self.handle_arp_packet(packet)
            return

        if packet.haslayer(IP):
            ip_layer = packet[IP]

        elif packet.haslayer(IPv6):
            ip_layer = packet[IPv6]

        else:
            return

        captured_at = datetime.now()

        # Yakalanan paketin baytları Scapy'de hazır tutulur; bir kez
        # alınıp hem uzunluk hem PCAP arabelleği için kullanılır.
        raw_bytes = bytes(packet)

        captured_at_text = captured_at.strftime("%Y-%m-%d %H:%M:%S")

        protocol = "OTHER"
        source_port = None
        destination_port = None
        source_mac = None
        tcp_flags = ""

        if packet.haslayer(Ether):
            source_mac = str(packet[Ether].src)

        if packet.haslayer(TCP):
            protocol = "TCP"

            source_port = int(packet[TCP].sport)

            destination_port = int(packet[TCP].dport)

            tcp_flags = str(packet[TCP].flags)

        elif packet.haslayer(UDP):
            protocol = "UDP"

            source_port = int(packet[UDP].sport)

            destination_port = int(packet[UDP].dport)

        elif is_icmp_packet(packet):
            protocol = "ICMP"

        packet_record = {
            "captured_at": captured_at_text,
            "source_ip": ip_layer.src,
            "destination_ip": ip_layer.dst,
            "protocol": protocol,
            "source_port": source_port,
            "destination_port": destination_port,
            "packet_length": len(raw_bytes),
        }

        recent_packet = {
            "time": captured_at.strftime("%H:%M:%S"),
            "source": ip_layer.src,
            "destination": ip_layer.dst,
            "protocol": protocol,
            "length": len(raw_bytes),
        }

        self.track_device(
            source_ip=ip_layer.src, source_mac=source_mac, seen_at=captured_at_text
        )

        try:
            self.collect_names(
                packet, ip_layer, source_port, destination_port, captured_at
            )

        except Exception:
            # Ad çıkarma hatası paket sayımını durdurmamalıdır.
            logger.exception("Domain or hostname extraction failed")

        try:
            detected_alerts = self.detector.analyze_packet(
                source_ip=ip_layer.src,
                protocol=protocol,
                destination_port=destination_port,
                tcp_flags=tcp_flags,
                destination_ip=ip_layer.dst,
                current_time=get_packet_time(packet),
                icmp_response=protocol == "ICMP" and is_icmp_response(packet),
            )

            # IPv6'da ARP yoktur; adresler ICMPv6 ile duyurulur.
            if protocol == "ICMP":
                neighbor = read_neighbor_advertisement(packet)

                if neighbor is not None:
                    spoofing_alert = self.detector.analyze_neighbor_advertisement(
                        *neighbor, current_time=get_packet_time(packet)
                    )

                    if spoofing_alert is not None:
                        detected_alerts.append(spoofing_alert)

            self.detector_error = None

        except Exception as error:
            detected_alerts = []
            self.detector_error = str(error)

            logger.exception("Packet threat analysis failed")

        raw_packet = (type(packet), raw_bytes, get_packet_time(packet))

        with self.lock:
            self.total_packets += 1

            if protocol == "TCP":
                self.tcp_packets += 1

            elif protocol == "UDP":
                self.udp_packets += 1

            elif protocol == "ICMP":
                self.icmp_packets += 1

            self.source_counter[ip_layer.src] += 1

            if destination_port is not None:
                self.port_counter[destination_port] += 1

            self.recent_packets.append(recent_packet)

            for alert in detected_alerts:
                self.security_alerts.appendleft(alert)

            self.pending_packets.append(packet_record)

            self.pending_alerts.extend(detected_alerts)

            self.trim_pending_records()

            self.raw_packets.append(raw_packet)

            self.last_updated = captured_at

    def collect_names(
        self,
        packet: Any,
        ip_layer: Any,
        source_port: int | None,
        destination_port: int | None,
        captured_at: datetime,
    ) -> None:
        """
        Paketteki alan adlarını ve cihaz adı
        duyurularını kaydedilmek üzere toplar.
        """

        domains = self.domain_extractor.extract(
            packet, str(ip_layer.src), str(ip_layer.dst), source_port, destination_port
        )

        hostnames = extract_hostnames(packet)

        if not domains and not hostnames:
            return

        seen_at = captured_at.strftime("%Y-%m-%d %H:%M:%S")

        device_ip = str(ip_layer.src)

        with self.lock:
            for domain, source in domains:
                key = (device_ip, domain, get_period_start(seen_at))

                visit = self.pending_domains.get(key)

                if visit is None:
                    if len(self.pending_domains) >= self.MAX_PENDING_DOMAINS:
                        continue

                    visit = {
                        "device_ip": device_ip,
                        "domain": domain,
                        "source": source,
                        "period_start": key[2],
                        "first_seen": seen_at,
                        "last_seen": seen_at,
                        "hit_count": 0,
                    }

                    self.pending_domains[key] = visit

                visit["hit_count"] += 1
                visit["last_seen"] = seen_at
                visit["source"] = source

                # Aynı cihaz ve alan adı listede bir kez görünür.
                for item in list(self.recent_domains):
                    if item["device"] == device_ip and item["domain"] == domain:
                        self.recent_domains.remove(item)

                self.recent_domains.appendleft(
                    {
                        "time": captured_at.strftime("%H:%M:%S"),
                        "device": device_ip,
                        "domain": domain,
                        "source": source,
                    }
                )

            for ip_value, hostname, source, mac_address in hostnames:
                self.pending_hostnames[ip_value] = {
                    "ip_address": ip_value,
                    "hostname": hostname,
                    "hostname_source": source,
                    "mac_address": mac_address,
                    "seen_at": seen_at,
                }

    def handle_arp_packet(self, packet: Any) -> None:
        """
        ARP yanıtlarını (is-at) ARP spoofing, istekleri
        (who-has) ağ taraması kuralına göre kontrol eder.
        """

        arp_layer = packet[ARP]
        operation = int(arp_layer.op)

        # 1 = who-has (istek), 2 = is-at (yanıt).
        if operation not in (1, 2):
            return

        try:
            if operation == 1:
                alert = self.detector.analyze_arp_request(
                    source_ip=str(arp_layer.psrc),
                    target_ip=str(arp_layer.pdst),
                    current_time=get_packet_time(packet),
                )

            else:
                alert = self.detector.analyze_arp_reply(
                    ip_value=str(arp_layer.psrc),
                    mac_address=str(arp_layer.hwsrc),
                    current_time=get_packet_time(packet),
                )

            self.detector_error = None

        except Exception as error:
            alert = None
            self.detector_error = str(error)

            logger.exception("ARP analysis failed")

        if alert is None:
            return

        with self.lock:
            self.security_alerts.appendleft(alert)

            self.pending_alerts.append(alert)

    def get_capture_packets(self) -> list[Any]:
        """
        PCAP dışa aktarımı için bellekteki paketleri
        ham baytlarından yeniden oluşturur.
        """

        with self.lock:
            stored_packets = list(self.raw_packets)

        packets = []

        for packet_class, raw_bytes, packet_time in stored_packets:
            packet = packet_class(raw_bytes)
            packet.time = packet_time

            packets.append(packet)

        return packets

    def export_capture_pcap(self) -> tuple[bytes, str] | None:
        """
        Bellekteki paketleri PCAP olarak döndürür:
        (dosya baytları, dosya adı) veya paket yoksa None.

        Baytlar döndürülür; böylece sonuç ayrı bir süreçten
        de gönderilebilir.
        """

        from export_manager import create_pcap_export

        export_result = create_pcap_export(self.get_capture_packets())

        if export_result is None:
            return None

        return export_result["buffer"].getvalue(), export_result["filename"]

    def apply_detector_settings(self, values: Mapping[str, Any]) -> None:
        """
        Ayarlar sayfasında kaydedilen eşikleri ve güvenilir
        cihazları dedektöre uygular.
        """

        for name, value in values.items():
            if name in ThreatDetector.CONFIGURABLE_SETTINGS:
                setattr(self.detector, name, int(value))

            elif name == "trusted_ips":
                self.detector.trusted_devices = parse_trusted_devices(value)[0]

    def get_capture_packet_count(self) -> int:
        """
        PCAP dosyasına aktarılabilecek
        paket sayısını döndürür.
        """

        with self.lock:
            return len(self.raw_packets)
