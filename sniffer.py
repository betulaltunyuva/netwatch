from collections import Counter, deque
from collections.abc import Mapping
from datetime import datetime
from threading import Lock
from time import monotonic, time
from typing import Any

from database import (
    load_device_baselines,
    save_alerts,
    save_device_baselines,
    save_packets,
)
from detector import Alert, ThreatDetector, parse_trusted_devices
from device_identity import extract_hostnames
from device_manager import (
    create_new_device_alert,
    find_new_devices,
    is_local_ip,
    save_device_hostnames,
    save_devices,
)
from domain_extractor import DomainExtractor
from domain_manager import get_period_start, save_domain_visits
from logger import get_logger

logger = get_logger(__name__)


try:
    # scapy.all bütün protokol katmanlarını yükler (paketlerin tam
    # çözümlenmesi için); sınıflar tanımlandıkları modüllerden alınır.
    import scapy.all  # noqa: F401
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.l2 import ARP, Ether
    from scapy.sendrecv import AsyncSniffer

    SCAPY_AVAILABLE = True
    SCAPY_IMPORT_ERROR = None

except Exception as error:
    SCAPY_AVAILABLE = False
    SCAPY_IMPORT_ERROR = str(error)


class NetworkMonitor:
    """
    Ağ paketlerini arka planda yakalar.

    Paketleri analiz eder, veritabanına kaydeder,
    cihazları takip eder ve PCAP dışa aktarımı için
    ham paketleri bellekte tutar.
    """

    DEVICE_UPDATE_INTERVAL = 10
    RAW_PACKET_BUFFER_SIZE = 5000

    # Veritabanına uzun süre yazılamazsa bekleyen kayıtlar
    # belleği doldurmasın diye en eski kayıtlar atılır.
    MAX_PENDING_PACKETS = 50000
    MAX_PENDING_ALERTS = 5000

    # Paketler veritabanına tek tek değil, en geç her saniye
    # ya da 1.000 paket birikince toplu olarak kaydedilir. Her
    # kayıtta bağlantı açılıp kapandığı için küçük gruplar yavaştır:
    # 100'lük gruplar saniyede ~2.600, 1.000'lik gruplar ~13.000
    # paket yazar (docs/performance.md).
    DATABASE_BATCH_SIZE = 1000
    DATABASE_FLUSH_INTERVAL = 1

    # Öğrenilmiş cihaz trafiği bu aralıkla kaydedilir (saniye).
    BASELINE_SAVE_INTERVAL = 60

    # Yakalama başladıktan sonra hata kontrolü
    # için beklenecek süre (saniye).
    CAPTURE_STARTUP_CHECK = 1

    def __init__(
        self,
        interface: str | None = None,
        detector: ThreatDetector | None = None,
        new_device_alerts: bool = True,
    ) -> None:
        self.lock = Lock()

        # Ağa daha önce görülmemiş bir cihaz katılınca uyarı verilir.
        self.new_device_alerts = new_device_alerts

        # Dinlenecek ağ arayüzü. Boş bırakılırsa
        # Scapy varsayılan arayüzü kullanır.
        self.interface = interface or None

        # Her monitörün kendi saldırı tespit nesnesi vardır;
        # ayarlar sayfası aynı nesneyi değiştirir.
        self.detector = detector if detector is not None else ThreatDetector()

        self.sniffer: AsyncSniffer | None = None
        self.running = False
        self.sample_mode = False

        self.capture_error: str | None = None
        self.database_error: str | None = None
        self.detector_error: str | None = None
        self.device_error: str | None = None

        self.total_packets = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0

        self.source_counter: Counter[str] = Counter()
        self.port_counter: Counter[int] = Counter()

        self.recent_packets: deque[dict[str, Any]] = deque(maxlen=10)

        self.security_alerts: deque[Alert] = deque(maxlen=10)

        # PCAP dışa aktarımı için (paket sınıfı, ham baytlar, zaman).
        # Scapy paketinin kopyası yerine baytlar tutulur; kopyalama
        # paket işleme süresinin yaklaşık yarısını alıyordu.
        self.raw_packets: deque[tuple[Any, bytes, float]] = deque(
            maxlen=self.RAW_PACKET_BUFFER_SIZE
        )

        self.device_last_updates: dict[str, float] = {}

        # İşlenirken hata veren ve atlanan paket sayısı.
        self.skipped_packets = 0

        # Veritabanına kaydedilmeyi bekleyen veriler.
        self.pending_packets: list[dict[str, Any]] = []
        self.pending_alerts: list[Alert] = []

        # (cihaz, alan adı, saat) -> ziyaret kaydı
        self.pending_domains: dict[tuple[str, str, str], dict[str, Any]] = {}

        # IP adresi -> cihaz adı kaydı
        self.pending_hostnames: dict[str, dict[str, Any]] = {}

        # IP adresi -> son görülen cihaz kaydı
        self.pending_devices: dict[str, dict[str, Any]] = {}

        # Bellek sınırı yüzünden atılan kayıt sayısı.
        self.dropped_records = 0

        self.domain_extractor = DomainExtractor()

        self.recent_domains: deque[dict[str, Any]] = deque(maxlen=10)

        self.last_database_flush = monotonic()
        self.last_updated = datetime.now()

        # Son paketin geldiği an (Unix zamanı); sağlık kontrolü için.
        self.last_packet_time: float | None = None

        # Öğrenilmiş cihaz trafiği yalnızca canlı yakalamada
        # veritabanından yüklenir ve kaydedilir; kayıtlı trafiği
        # oynatan değerlendirme veritabanına dokunmaz.
        self.baselines_enabled = False
        self.last_baseline_save = monotonic()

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

    def is_capture_thread_alive(self) -> bool:
        """
        Paket yakalama thread'inin hâlâ
        çalışıp çalışmadığını kontrol eder.
        """

        if self.sniffer is None:
            return False

        capture_thread = getattr(self.sniffer, "thread", None)

        return capture_thread is not None and capture_thread.is_alive()

    def check_capture_health(self) -> None:
        """
        Yakalama sonradan beklenmedik şekilde
        durduysa durumu ve hata mesajını günceller.
        """

        if not self.running or self.is_capture_thread_alive():
            return

        self.running = False

        error = getattr(self.sniffer, "exception", None)

        self.capture_error = "Packet capture stopped unexpectedly" + (
            f": {error}" if error else "."
        )

        logger.error(self.capture_error)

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

    def track_device(
        self, source_ip: str, source_mac: str | None, seen_at: str
    ) -> None:
        """Yerel ağdaki kaynak cihazı kaydeder."""

        if not is_local_ip(source_ip):
            return

        current_time = monotonic()

        last_update = self.device_last_updates.get(source_ip, 0)

        passed_time = current_time - last_update

        if passed_time < self.DEVICE_UPDATE_INTERVAL:
            return

        # Veritabanına yazma işlemi yakalama thread'ini
        # yavaşlatmasın diye burada yapılmaz; cihaz
        # flush_database ile toplu kaydedilir.
        with self.lock:
            self.pending_devices[source_ip] = {
                "ip_address": source_ip,
                "mac_address": source_mac,
                "seen_at": seen_at,
            }

        self.device_last_updates[source_ip] = current_time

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

        # Veritabanına yazma işlemi yakalama thread'ini
        # yavaşlatmasın diye burada yapılmaz; app.py
        # içindeki arka plan döngüsü her saniye kaydeder.

    MAX_PENDING_DOMAINS = 5000

    # Her pakette listeyi kaydırmamak için sınır bu kadar
    # aşılınca toplu olarak kırpılır.
    PENDING_TRIM_STEP = 500

    def trim_pending_records(self, force: bool = False) -> None:
        """
        Bekleyen kayıtlar sınırı aşarsa en eskilerini atar.
        self.lock tutulurken çağrılmalıdır.
        """

        for name, limit in (
            ("pending_packets", self.MAX_PENDING_PACKETS),
            ("pending_alerts", self.MAX_PENDING_ALERTS),
        ):
            records = getattr(self, name)
            overflow = len(records) - limit

            if overflow <= 0:
                continue

            if not force and overflow < self.PENDING_TRIM_STEP:
                continue

            del records[:overflow]

            if self.dropped_records == 0:
                logger.warning(
                    "Database is not reachable; oldest pending "
                    "records are being dropped to limit memory use"
                )

            self.dropped_records += overflow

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

    def load_baselines(self) -> None:
        """Kaydedilmiş cihaz profillerini dedektöre yükler."""

        try:
            self.detector.baseline.load(load_device_baselines())

        except Exception:
            logger.exception("Learned device traffic could not be loaded")

        self.baselines_enabled = True

    def save_baselines(self, force: bool = False) -> None:
        """Değişen cihaz profillerini belirli aralıklarla kaydeder."""

        if not self.baselines_enabled:
            return

        current_time = monotonic()

        if not force and (
            current_time - self.last_baseline_save < self.BASELINE_SAVE_INTERVAL
        ):
            return

        self.last_baseline_save = current_time

        try:
            save_device_baselines(self.detector.baseline.export_changed())

        except Exception:
            logger.exception("Learned device traffic could not be saved")

    def flush_database(self, force: bool = False) -> int:
        """
        Bekleyen paketleri ve uyarıları
        SQLite veritabanına toplu kaydeder.
        """

        self.save_baselines(force)

        current_time = monotonic()

        with self.lock:
            should_flush = (
                force
                or (len(self.pending_packets) >= self.DATABASE_BATCH_SIZE)
                or (
                    (
                        self.pending_packets
                        or self.pending_alerts
                        or self.pending_domains
                        or self.pending_hostnames
                        or self.pending_devices
                    )
                    and (
                        current_time - self.last_database_flush
                        >= self.DATABASE_FLUSH_INTERVAL
                    )
                )
            )

            if not should_flush:
                return 0

            packets_to_save = self.pending_packets
            alerts_to_save = self.pending_alerts

            domains_to_save = list(self.pending_domains.values())

            hostnames_to_save = list(self.pending_hostnames.values())

            devices_to_save = list(self.pending_devices.values())

            self.pending_packets = []
            self.pending_alerts = []
            self.pending_domains = {}
            self.pending_hostnames = {}
            self.pending_devices = {}

            self.last_database_flush = current_time

        # Cihazlar paketlerden önce kaydedilir; böylece yeni
        # cihazın ilk paketleri de paket sayısına eklenir.
        if devices_to_save:
            try:
                new_devices = (
                    find_new_devices(devices_to_save) if self.new_device_alerts else []
                )

                save_devices(devices_to_save)
                self.device_error = None

                # Uyarı yalnızca cihaz kaydedildikten sonra oluşturulur;
                # böylece aynı cihaz için ikinci kez uyarı verilmez.
                if new_devices:
                    hostnames = {
                        item["ip_address"]: item["hostname"]
                        for item in hostnames_to_save
                    }
                    new_device_alerts = [
                        create_new_device_alert(
                            device, hostnames.get(device["ip_address"])
                        )
                        for device in new_devices
                    ]
                    alerts_to_save = alerts_to_save + new_device_alerts

                    with self.lock:
                        for alert in new_device_alerts:
                            self.security_alerts.appendleft(alert)

            except Exception as error:
                self.device_error = str(error)

                logger.exception("Device tracking failed")

                # Cihaz bir sonraki güncellemede tekrar eklenir.
                self.device_last_updates.clear()

        try:
            save_packets(packets_to_save)

            if alerts_to_save:
                save_alerts(alerts_to_save)

            # Cihaz adları ve alan adları kaybolursa sorun
            # büyük değildir; hata durumunda yeniden denenmez.
            if hostnames_to_save:
                save_device_hostnames(hostnames_to_save)

            if domains_to_save:
                save_domain_visits(domains_to_save)

            self.database_error = None

            return len(packets_to_save)

        except Exception as error:
            self.database_error = str(error)

            logger.exception("Database batch write failed")

            # Geçici bir veritabanı hatasında
            # kayıtların kaybolmasını engeller.
            with self.lock:
                self.pending_packets = packets_to_save + self.pending_packets

                self.pending_alerts = alerts_to_save + self.pending_alerts

                self.trim_pending_records(force=True)

            return 0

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

    def get_health(self) -> dict[str, Any]:
        """Paket yakalamanın ve kayıtların durumunu döndürür."""

        self.check_capture_health()

        with self.lock:
            pending_records = (
                len(self.pending_packets)
                + len(self.pending_alerts)
                + len(self.pending_devices)
                + len(self.pending_domains)
                + len(self.pending_hostnames)
            )
            total_packets = self.total_packets

        if self.sample_mode:
            mode = "sample"
        elif self.running:
            mode = "live"
        else:
            mode = "unavailable"

        seconds_since_last_packet = (
            round(time() - self.last_packet_time, 1)
            if self.last_packet_time is not None
            else None
        )

        return {
            "mode": mode,
            "interface": self.interface or "default",
            "error": self.capture_error,
            "total_packets": total_packets,
            "skipped_packets": self.skipped_packets,
            "seconds_since_last_packet": seconds_since_last_packet,
            "pending_records": pending_records,
            "dropped_records": self.dropped_records,
            "database_error": self.database_error,
            "detector_error": self.detector_error,
            "device_error": self.device_error,
        }

    def get_capture_packet_count(self) -> int:
        """
        PCAP dosyasına aktarılabilecek
        paket sayısını döndürür.
        """

        with self.lock:
            return len(self.raw_packets)

    def get_summary(self) -> dict[str, Any]:
        """Canlı dashboard verilerini oluşturur."""

        self.check_capture_health()

        with self.lock:
            total_packets = self.total_packets

            tcp_packets = self.tcp_packets

            udp_packets = self.udp_packets

            icmp_packets = self.icmp_packets

            top_sources = [
                {"ip": ip, "packets": count}
                for ip, count in self.source_counter.most_common(5)
            ]

            top_ports = [
                {"port": port, "packets": count}
                for port, count in self.port_counter.most_common(5)
            ]

            recent_packets = list(self.recent_packets)

            recent_domains = list(self.recent_domains)

            security_alerts = list(self.security_alerts)

            last_updated = self.last_updated.strftime("%Y-%m-%d %H:%M:%S")

        alert_messages = []

        if self.capture_error:
            alert_messages.append(self.capture_error)

        if self.database_error:
            alert_messages.append(f"Database error: {self.database_error}")

        if self.detector_error:
            alert_messages.append(f"Detector error: {self.detector_error}")

        if self.dropped_records:
            alert_messages.append(
                f"{self.dropped_records} records were dropped "
                "because the database could not be written."
            )

        if self.device_error:
            alert_messages.append(f"Device tracking error: {self.device_error}")

        if self.skipped_packets:
            alert_messages.append(
                f"{self.skipped_packets} packets could not "
                "be processed and were skipped. "
                "See logs/netwatch.log for details."
            )

        for alert in security_alerts:
            alert_messages.append(f"[{alert['severity']}] {alert['message']}")

        if total_packets == 0 and not self.capture_error:
            alert_messages.append("Waiting for network packets.")

        elif total_packets > 0 and not alert_messages:
            alert_messages.append("No suspicious activity detected.")

        if self.sample_mode:
            data_mode = "sample"

        elif self.running:
            data_mode = "live"

        else:
            data_mode = "unavailable"

        return {
            "total_packets": total_packets,
            "tcp_packets": tcp_packets,
            "udp_packets": udp_packets,
            "icmp_packets": icmp_packets,
            "skipped_packets": self.skipped_packets,
            "alerts": alert_messages,
            "top_sources": top_sources,
            "top_ports": top_ports,
            "recent_packets": recent_packets,
            "recent_domains": recent_domains,
            "last_updated": last_updated,
            "data_mode": data_mode,
            "interface": (self.interface or "default"),
        }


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

# ICMPv6'da 128'den küçük türler hata mesajıdır; 129 echo reply.
ICMPV6_ECHO_REPLY = 129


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

            return icmp_type < 128 or icmp_type == ICMPV6_ECHO_REPLY

    return False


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
