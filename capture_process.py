"""
Paket yakalamayı web sunucusundan ayrı bir süreçte çalıştırır.

Neden ayrı süreç?

- Python aynı anda tek bir thread'de Python kodu çalıştırır (GIL).
  Paket yakalama, sayfa ve JSON üretimiyle aynı süreçte olunca
  yoğun anlarda paket kaçırabilir; ayrı süreçte kendi çekirdeğini
  kullanır.
- Yakalama tarafında bir çökme web sunucusunu durdurmaz; ana süreç
  yakalama sürecini yeniden başlatır.

Yakalama, tespit ve veritabanına yazma alt süreçte yapılır. Ana
süreç canlı özet, PCAP ve sağlık bilgisini bir Pipe üzerinden ister,
ayarlar değişince alt sürece gönderir. Alt sürecin günlük kayıtları
bir kuyrukla ana sürece iletilir; dosyaya yalnızca ana süreç yazar
(iki sürecin aynı dosyayı döndürmesi Windows'ta hata verir).
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import signal
import threading
from collections import deque
from collections.abc import Callable, Mapping
from logging.handlers import QueueHandler, QueueListener
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from multiprocessing.queues import Queue
from time import monotonic
from typing import TYPE_CHECKING, Any, Protocol

from detector import ThreatDetector
from logger import get_logger

if TYPE_CHECKING:
    # Yalnızca tip denetimi için; Scapy ana süreçte yüklenmez.
    from config import NetWatchConfig
    from sniffer import NetworkMonitor

logger = get_logger(__name__)

# Bütün sistemlerde aynı davranış için yeni süreç sıfırdan başlatılır
# (Windows'ta tek seçenek; Linux'taki fork, thread'lerle güvenli değildir).
CONTEXT = multiprocessing.get_context("spawn")

# Alt sürecin açılması (modüller ve Scapy yüklenir) için en uzun süre.
START_TIMEOUT = 60

# Bir isteğin cevabı için en uzun süre (PCAP 5.000 paket olabilir).
REQUEST_TIMEOUT = 15

# Kapanırken bekleyen kayıtların yazılması için en uzun süre.
STOP_TIMEOUT = 15

# Alt süreç RESTART_WINDOW saniye içinde en fazla bu kadar
# yeniden başlatılır; sürekli çöküyorsa denemeyi bırakır.
MAX_RESTARTS = 3
RESTART_WINDOW = 600

# Alt sürecin komut beklerken kayıtları yazma aralığı (saniye).
WORKER_POLL_INTERVAL = 0.25


class CaptureUnavailableError(RuntimeError):
    """Yakalama süreci çalışmıyor veya cevap vermiyor."""


class Monitor(Protocol):
    """
    Web uygulamasının yakalamadan beklediği arayüz.

    Aynı süreçteki NetworkMonitor ve ayrı süreci yöneten
    CaptureProcess bu arayüzü sağlar; mypy ikisini de denetler.
    """

    detector: ThreatDetector

    def start(self) -> bool: ...

    def stop(self) -> None: ...

    def flush_database(self, force: bool = False) -> int: ...

    def get_summary(self) -> dict[str, Any]: ...

    def get_health(self) -> dict[str, Any]: ...

    def get_capture_packet_count(self) -> int: ...

    def export_capture_pcap(self) -> tuple[bytes, str] | None: ...

    def apply_detector_settings(self, values: Mapping[str, Any]) -> None: ...


# Alt süreçte yakalamayı yapacak NetworkMonitor'ı oluşturan fonksiyon.
MonitorFactory = Callable[["NetWatchConfig"], "NetworkMonitor"]


def create_live_monitor(config: NetWatchConfig) -> NetworkMonitor:
    """Alt süreçte canlı yakalama yapan monitörü oluşturur."""

    from sniffer import NetworkMonitor

    return NetworkMonitor(
        interface=config.interface, new_device_alerts=config.new_device_alerts
    )


class ForwardToLogger(logging.Handler):
    """Alt süreçten gelen kayıtları ana süreçteki aynı ada sahip logger'a verir."""

    def emit(self, record: logging.LogRecord) -> None:
        logging.getLogger(record.name).handle(record)


def run_capture_worker(
    config: NetWatchConfig,
    connection: Connection,
    log_queue: Queue[logging.LogRecord],
    monitor_factory: MonitorFactory,
) -> None:
    """
    Alt sürecin ana fonksiyonu.

    Komutları bekler, aralarda bekleyen kayıtları veritabanına
    yazar. "stop" komutu gelince veya ana süreç kapanınca
    yakalamayı durdurup kalan kayıtları yazar.
    """

    # Ctrl+C konsoldaki bütün süreçlere gider. Alt süreç onu
    # yok sayar; ana süreç kapanırken "stop" komutunu gönderir.
    signal.signal(signal.SIGINT, signal.SIG_IGN)

    netwatch_logger = logging.getLogger("netwatch")
    netwatch_logger.handlers.clear()
    netwatch_logger.addHandler(QueueHandler(log_queue))
    netwatch_logger.setLevel(logging.INFO)

    import database

    database.configure_database(config.database_path)

    monitor = monitor_factory(config)

    handlers = {
        "summary": lambda _: monitor.get_summary(),
        "health": lambda _: monitor.get_health(),
        "packet_count": lambda _: monitor.get_capture_packet_count(),
        "pcap": lambda _: monitor.export_capture_pcap(),
        "apply_settings": monitor.apply_detector_settings,
        "detector_settings": lambda _: monitor.detector.get_settings(),
    }

    monitor.start()

    try:
        connection.send(("ready", os.getpid()))

        while True:
            if connection.poll(WORKER_POLL_INTERVAL):
                command, argument = connection.recv()

                if command == "stop":
                    break

                try:
                    reply = (True, handlers[command](argument))

                except Exception as error:
                    logger.exception("Capture process command %s failed", command)
                    reply = (False, f"{type(error).__name__}: {error}")

                connection.send(reply)

            monitor.flush_database()

    except (EOFError, OSError):
        # Ana süreç beklenmedik şekilde kapandı.
        pass

    finally:
        monitor.stop()

        try:
            connection.send(("stopped", None))

        except (OSError, ValueError):
            pass


class CaptureProcess:
    """
    Ana süreçte NetworkMonitor'un yerini tutar; işi alt sürece yaptırır.

    detector, ayarlar sayfasının okuduğu ve değiştirdiği yerel kopyadır;
    değerleri apply_detector_settings() ile alt sürece gönderilir.
    """

    def __init__(
        self,
        config: NetWatchConfig,
        detector: ThreatDetector | None = None,
        monitor_factory: MonitorFactory = create_live_monitor,
    ) -> None:
        self.config = config
        self.interface = config.interface
        self.detector = detector if detector is not None else ThreatDetector()
        self.monitor_factory = monitor_factory

        self.lock = threading.Lock()

        self.process: BaseProcess | None = None
        self.connection: Connection | None = None
        self.pid: int | None = None

        # start() çağrıldı ve stop() henüz çağrılmadı.
        self.should_run = False

        self.restart_times: deque[float] = deque()
        self.restarts = 0
        self.last_error: str | None = None

        self.log_queue: Queue[logging.LogRecord] | None = None
        self.log_listener: QueueListener | None = None

    # --- süreç yönetimi -----------------------------------------------

    def start(self) -> bool:
        """Yakalama sürecini başlatır."""

        with self.lock:
            if self.should_run and self.is_alive():
                return True

            self.should_run = True

            if self.log_listener is None:
                self.log_queue = CONTEXT.Queue()
                self.log_listener = QueueListener(self.log_queue, ForwardToLogger())
                self.log_listener.start()

            return self._spawn()

    def is_alive(self) -> bool:
        return self.process is not None and self.process.is_alive()

    def _spawn(self) -> bool:
        parent_connection, child_connection = CONTEXT.Pipe()

        process = CONTEXT.Process(
            target=run_capture_worker,
            args=(self.config, child_connection, self.log_queue, self.monitor_factory),
            name="netwatch-capture",
            daemon=True,
        )

        process.start()
        child_connection.close()

        try:
            if not parent_connection.poll(START_TIMEOUT):
                raise TimeoutError("the capture process did not start in time")

            _, pid = parent_connection.recv()

        except (EOFError, OSError, TimeoutError) as error:
            process.terminate()
            process.join(STOP_TIMEOUT)
            parent_connection.close()

            self.last_error = f"Capture process could not be started: {error}"
            logger.error(self.last_error)

            return False

        self.process = process
        self.connection = parent_connection
        self.pid = pid
        self.last_error = None

        logger.info("Packet capture process started (pid %s)", pid)

        # Ayarlar ana süreçte tutulur; yeni süreç onları alır.
        self._call("apply_settings", self.detector.get_settings())

        return True

    def _discard_process(self) -> None:
        if self.connection is not None:
            self.connection.close()

        if self.process is not None and self.process.is_alive():
            self.process.terminate()
            self.process.join(STOP_TIMEOUT)

        self.process = None
        self.connection = None
        self.pid = None

    def _ensure_running(self) -> bool:
        """Süreç çalışıyorsa True; çökmüşse sınır içinde yeniden başlatır."""

        if not self.should_run:
            return False

        if self.is_alive() and self.connection is not None:
            return True

        if self.process is not None:
            exit_code = self.process.exitcode
            self._discard_process()

            self.last_error = (
                f"Capture process stopped unexpectedly (exit code {exit_code})."
            )
            logger.error(self.last_error)

        now = monotonic()

        while self.restart_times and now - self.restart_times[0] > RESTART_WINDOW:
            self.restart_times.popleft()

        if len(self.restart_times) >= MAX_RESTARTS:
            self.last_error = (
                "Capture process stopped repeatedly and was not restarted again. "
                "Restart NetWatch; see the log for details."
            )
            return False

        self.restart_times.append(now)
        self.restarts += 1

        logger.warning("Restarting the capture process (restart %s)", self.restarts)

        return self._spawn()

    def _call(self, command: str, argument: Any = None) -> Any:
        """Alt sürece komut gönderir ve cevabı döndürür. Kilit tutulmalıdır."""

        if self.connection is None:
            raise CaptureUnavailableError(self.last_error or "Capture is not running.")

        try:
            self.connection.send((command, argument))

            if not self.connection.poll(REQUEST_TIMEOUT):
                raise TimeoutError(f"no answer to {command!r}")

            succeeded, value = self.connection.recv()

        except (EOFError, OSError, TimeoutError) as error:
            self.last_error = f"Capture process did not answer: {error}"
            logger.error(self.last_error)
            self._discard_process()

            raise CaptureUnavailableError(self.last_error) from error

        if not succeeded:
            raise RuntimeError(value)

        return value

    def request(self, command: str, argument: Any = None) -> Any:
        """Gerekirse süreci yeniden başlatıp komut gönderir."""

        with self.lock:
            if not self._ensure_running():
                raise CaptureUnavailableError(
                    self.last_error or "Packet capture has not been started."
                )

            return self._call(command, argument)

    def stop(self) -> None:
        """Yakalamayı durdurur; alt süreç bekleyen kayıtları yazar."""

        with self.lock:
            was_running = self.should_run
            self.should_run = False

            process = self.process

            if (
                self.connection is not None
                and process is not None
                and process.is_alive()
            ):
                try:
                    self.connection.send(("stop", None))

                    # Alt süreç kayıtları yazıp "stopped" gönderene kadar bekler.
                    while self.connection.poll(STOP_TIMEOUT):
                        if self.connection.recv()[0] == "stopped":
                            break

                except (EOFError, OSError):
                    pass

                process.join(STOP_TIMEOUT)

            self._discard_process()

            if self.log_listener is not None:
                self.log_listener.stop()
                self.log_listener = None
                self.log_queue = None

        if was_running:
            logger.info("Packet capture process stopped")

    # --- NetworkMonitor ile aynı arayüz --------------------------------

    def flush_database(self, force: bool = False) -> int:
        """Kayıtları alt süreç kendisi yazar; burada yapılacak bir şey yoktur."""

        return 0

    def get_summary(self) -> dict[str, Any]:
        try:
            return self.request("summary")

        except (CaptureUnavailableError, RuntimeError) as error:
            return self.unavailable_summary(str(error))

    def unavailable_summary(self, reason: str) -> dict[str, Any]:
        """Süreç çalışmıyorken dashboard'un göstereceği boş özet."""

        from sniffer import NetworkMonitor

        placeholder = NetworkMonitor(interface=self.interface)
        placeholder.capture_error = reason

        return placeholder.get_summary()

    def get_health(self) -> dict[str, Any]:
        try:
            health = self.request("health")

        except (CaptureUnavailableError, RuntimeError) as error:
            health = {
                "mode": "unavailable",
                "interface": self.interface or "default",
                "error": str(error),
            }

        health["process"] = {
            "separate": True,
            "running": self.is_alive(),
            "pid": self.pid,
            "restarts": self.restarts,
        }

        return health

    def get_capture_packet_count(self) -> int:
        try:
            return self.request("packet_count")

        except (CaptureUnavailableError, RuntimeError):
            return 0

    def export_capture_pcap(self) -> tuple[bytes, str] | None:
        try:
            return self.request("pcap")

        except (CaptureUnavailableError, RuntimeError):
            logger.exception("PCAP export from the capture process failed")
            return None

    def apply_detector_settings(self, values: Mapping[str, Any]) -> None:
        """
        Değişen ayarları alt sürece gönderir. Süreç o an çalışmıyorsa
        yeniden başladığında ayarları zaten alır.
        """

        try:
            self.request("apply_settings", values)

        except (CaptureUnavailableError, RuntimeError):
            logger.warning("Settings will be applied when the capture process starts")

    def get_worker_detector_settings(self) -> dict[str, Any]:
        """Alt süreçteki dedektörün geçerli ayarları (testler ve sorun giderme)."""

        return self.request("detector_settings")
