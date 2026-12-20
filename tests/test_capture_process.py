import os
import unittest
from time import sleep

import database
from capture_process import CaptureProcess
from config import NetWatchConfig
from sniffer import NetworkMonitor
from tests.support import create_test_app, make_temporary_directory


class SampleMonitor(NetworkMonitor):
    """Ağı dinlemeyen monitör: örnek veriyle çalışır (yetki gerektirmez)."""

    def start(self):
        self.activate_sample_mode("Test capture.")
        return False


def create_sample_monitor(config):
    """Alt süreçte çalışır; spawn ile çağrılabilmesi için modül düzeyindedir."""

    return SampleMonitor(interface=config.interface)


class LiveMonitor(NetworkMonitor):
    """Paket yakalıyormuş gibi davranan monitör (sağlık testleri için)."""

    def start(self):
        self.running = True
        return True

    def check_capture_health(self):
        pass


def start_capture_process(test):
    """Geçici veritabanıyla çalışan bir yakalama süreci başlatır."""

    folder = make_temporary_directory(test)
    config = NetWatchConfig(data_dir=folder / "data", log_dir=None)

    previous_path = database.configure_database(config.database_path)
    database.init_database()
    database.configure_database(previous_path)

    capture = CaptureProcess(config, monitor_factory=create_sample_monitor)

    cleanup = test.addClassCleanup if isinstance(test, type) else test.addCleanup
    cleanup(capture.stop)

    if not capture.start():
        raise RuntimeError(capture.last_error)

    return capture


def wait_for(condition, seconds=5):
    for _ in range(int(seconds / 0.05)):
        if condition():
            return True
        sleep(0.05)

    return condition()


class CaptureProcessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = start_capture_process(cls)

    def test_capture_runs_in_another_process(self):
        health = self.capture.get_health()

        self.assertTrue(health["process"]["separate"])
        self.assertTrue(health["process"]["running"])
        self.assertNotEqual(health["process"]["pid"], os.getpid())
        self.assertEqual(health["mode"], "sample")

        self.assertEqual(self.capture.get_summary()["data_mode"], "sample")

    def test_settings_reach_the_worker(self):
        self.capture.detector.PORT_SCAN_PORT_LIMIT = 33
        self.capture.detector.trusted_ips = {"192.168.1.5"}

        self.capture.apply_detector_settings(self.capture.detector.get_settings())

        worker_settings = self.capture.get_worker_detector_settings()

        self.assertEqual(worker_settings["PORT_SCAN_PORT_LIMIT"], 33)
        self.assertEqual(worker_settings["trusted_ips"], ["192.168.1.5"])

    def test_worker_logs_reach_the_main_process(self):
        with self.assertLogs("netwatch", level="ERROR") as logs:
            with self.assertRaises(RuntimeError):
                self.capture.request("not-a-command")

            self.assertTrue(
                wait_for(lambda: any("not-a-command" in m for m in logs.output))
            )

    def test_pcap_export_without_packets(self):
        self.assertEqual(self.capture.get_capture_packet_count(), 0)
        self.assertIsNone(self.capture.export_capture_pcap())


class CaptureProcessRecoveryTests(unittest.TestCase):
    def test_crashed_worker_is_restarted_and_stop_ends_it(self):
        capture = start_capture_process(self)
        capture.detector.ICMP_FLOOD_PACKET_LIMIT = 77

        first_pid = capture.pid

        with self.assertLogs("netwatch", level="WARNING"):
            capture.process.terminate()
            capture.process.join(10)

            summary = capture.get_summary()

        self.assertEqual(summary["data_mode"], "sample")
        self.assertEqual(capture.restarts, 1)
        self.assertNotEqual(capture.pid, first_pid)

        # Yeniden başlayan süreç ayarları yeniden alır.
        self.assertEqual(
            capture.get_worker_detector_settings()["ICMP_FLOOD_PACKET_LIMIT"], 77
        )

        capture.stop()

        self.assertIsNone(capture.process)
        self.assertEqual(capture.get_summary()["data_mode"], "unavailable")
        self.assertEqual(capture.restarts, 1)

    def test_app_prepares_a_capture_process_without_starting_it(self):
        from app import create_app

        folder = make_temporary_directory(self)
        self.addCleanup(database.configure_database, database.DATABASE_PATH)

        app = create_app(NetWatchConfig(data_dir=folder, log_dir=None))
        services = app.extensions["netwatch"]

        self.assertIsInstance(services.monitor, CaptureProcess)
        self.assertIs(services.detector, services.monitor.detector)
        self.assertIsNone(services.monitor.process)

        in_process_app = create_app(
            NetWatchConfig(data_dir=folder, log_dir=None, capture_process=False)
        )

        self.assertIsInstance(
            in_process_app.extensions["netwatch"].monitor, NetworkMonitor
        )


class HealthApiTests(unittest.TestCase):
    def health(self, monitor):
        app = create_test_app(self, monitor=monitor)
        monitor.start()

        response = app.test_client().get("/api/health")

        return response.status_code, response.get_json(), response

    def test_live_capture_is_healthy(self):
        status_code, data, response = self.health(LiveMonitor())

        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["problems"], [])
        self.assertEqual(data["capture"]["mode"], "live")
        self.assertFalse(data["capture"]["process"]["separate"])
        self.assertTrue(data["database"]["ok"])
        self.assertEqual(
            data["database"]["schema_version"],
            data["database"]["expected_schema_version"],
        )
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_sample_mode_is_degraded(self):
        status_code, data, _ = self.health(SampleMonitor())

        self.assertEqual(status_code, 200)
        self.assertEqual(data["status"], "degraded")
        self.assertIn("sample data", data["warnings"][0])

    def test_stopped_capture_is_an_error(self):
        monitor = NetworkMonitor()
        monitor.start = lambda: False

        status_code, data, _ = self.health(monitor)

        self.assertEqual(status_code, 503)
        self.assertEqual(data["status"], "error")
        self.assertTrue(data["problems"][0].startswith("Capture:"))

    def test_unreadable_database_is_an_error(self):
        app = create_test_app(self, monitor=LiveMonitor())

        # Veritabanı yolu bir klasör olursa SQLite onu açamaz.
        folder = make_temporary_directory(self)
        database.configure_database(folder)

        response = app.test_client().get("/api/health")

        self.assertEqual(response.status_code, 503)
        self.assertTrue(response.get_json()["problems"][0].startswith("Database:"))


if __name__ == "__main__":
    unittest.main()
