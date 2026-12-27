"""
Bekleyen paket, uyarı, cihaz ve alan adı kayıtlarının sınırlanması
ve veritabanına toplu yazılması.
"""

from time import monotonic

from capture.state import MonitorState
from database import (
    load_device_baselines,
    save_alerts,
    save_device_baselines,
    save_packets,
)
from device_manager import (
    create_new_device_alert,
    find_new_devices,
    is_local_ip,
    save_device_hostnames,
    save_devices,
)
from domain_manager import save_domain_visits
from logger import get_logger

# Günlük kayıtları eskisi gibi "netwatch.sniffer" adıyla görünür.
logger = get_logger("sniffer")


class RecordWriter(MonitorState):
    """Kayıtları biriktirir ve toplu kaydeder."""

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
