"""Paket yakalamanın sınırları, sayaçları ve bekleyen kayıtları."""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime
from threading import Lock
from time import monotonic
from typing import TYPE_CHECKING, Any

from detector import Alert, ThreatDetector
from domain_extractor import DomainExtractor

if TYPE_CHECKING:
    from scapy.sendrecv import AsyncSniffer


class MonitorState:
    """NetworkMonitor'ün parçalarının paylaştığı durum."""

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

    MAX_PENDING_DOMAINS = 5000

    # Her pakette listeyi kaydırmamak için sınır bu kadar
    # aşılınca toplu olarak kırpılır.
    PENDING_TRIM_STEP = 500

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
