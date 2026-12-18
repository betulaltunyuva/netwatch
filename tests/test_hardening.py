import csv
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

import database
from device_manager import get_devices_data, save_devices
from export_manager import create_alert_csv, make_csv_safe
from sniffer import NetworkMonitor


class TemporaryDatabaseMixin:
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.original_data_dir = database.DATA_DIR
        self.original_database_path = database.DATABASE_PATH

        database.DATA_DIR = Path(self.temporary_directory.name)
        database.DATABASE_PATH = database.DATA_DIR / "test.db"
        database.init_database()

    def tearDown(self):
        database.DATA_DIR = self.original_data_dir
        database.DATABASE_PATH = self.original_database_path
        self.temporary_directory.cleanup()


class CsvSafetyTests(TemporaryDatabaseMixin, unittest.TestCase):
    def test_formula_cells_are_escaped(self):
        for value in ["=1+1", "+cmd", "-2", "@SUM(A1)", "\tx", "\rx"]:
            self.assertEqual(make_csv_safe(value), "'" + value)

    def test_normal_values_are_not_changed(self):
        for value in ["192.168.1.5", "PORT_SCAN", "", 42, None]:
            self.assertEqual(make_csv_safe(value), value)

    def test_alert_csv_does_not_contain_formulas(self):
        database.save_alerts(
            [
                {
                    "alert_type": "ARP_SPOOFING",
                    "severity": "HIGH",
                    "message": '=HYPERLINK("http://example.com","x")',
                    "source_ip": "192.168.1.9",
                    "created_at": "2026-12-18 10:00:00",
                }
            ]
        )

        export = create_alert_csv()
        text = export["buffer"].getvalue().decode("utf-8-sig")
        rows = list(csv.reader(StringIO(text)))

        self.assertEqual(rows[1][5], '\'=HYPERLINK("http://example.com","x")')


class DeviceBatchTests(TemporaryDatabaseMixin, unittest.TestCase):
    def test_devices_are_saved_in_one_batch(self):
        saved = save_devices(
            [
                {
                    "ip_address": "192.168.1.20",
                    "mac_address": "3C:22:FB:00:00:01",
                    "seen_at": "2026-12-18 10:00:00",
                },
                {
                    "ip_address": "192.168.1.21",
                    "mac_address": None,
                    "seen_at": "2026-12-18 10:00:05",
                },
                {
                    "ip_address": "8.8.8.8",
                    "mac_address": None,
                    "seen_at": "2026-12-18 10:00:05",
                },
            ]
        )

        self.assertEqual(saved, 2)

        devices = {
            device["ip_address"]: device
            for device in get_devices_data()["devices"]
        }

        self.assertEqual(set(devices), {"192.168.1.20", "192.168.1.21"})

    def test_older_update_does_not_move_last_seen_back(self):
        save_devices(
            [
                {
                    "ip_address": "192.168.1.20",
                    "mac_address": "3C:22:FB:00:00:01",
                    "seen_at": "2026-12-18 10:05:00",
                }
            ]
        )

        save_devices(
            [
                {
                    "ip_address": "192.168.1.20",
                    "mac_address": None,
                    "seen_at": "2026-12-18 10:00:00",
                }
            ]
        )

        device = get_devices_data()["devices"][0]

        self.assertEqual(device["last_seen"], "2026-12-18 10:05:00")
        self.assertEqual(device["mac_address"], "3C:22:FB:00:00:01")


class CaptureThreadTests(unittest.TestCase):
    def test_track_device_does_not_write_to_database(self):
        monitor = NetworkMonitor()

        with patch("sniffer.save_devices") as save_devices_mock:
            monitor.track_device(
                "192.168.1.30",
                "3C:22:FB:00:00:02",
                "2026-12-18 10:00:00",
            )

            save_devices_mock.assert_not_called()

            with patch("sniffer.save_packets"):
                monitor.flush_database(force=True)

        save_devices_mock.assert_called_once()
        self.assertEqual(
            save_devices_mock.call_args.args[0][0]["ip_address"],
            "192.168.1.30",
        )
        self.assertEqual(monitor.pending_devices, {})

    def test_pending_records_are_limited_when_database_fails(self):
        monitor = NetworkMonitor()
        monitor.MAX_PENDING_PACKETS = 10

        monitor.pending_packets = [{"id": number} for number in range(25)]

        with patch("sniffer.save_packets", side_effect=OSError("disk full")):
            monitor.flush_database(force=True)

        self.assertEqual(len(monitor.pending_packets), 10)
        self.assertEqual(monitor.pending_packets[0]["id"], 15)
        self.assertEqual(monitor.dropped_records, 15)

        messages = monitor.get_summary()["alerts"]

        self.assertTrue(
            any("records were dropped" in message for message in messages)
        )


if __name__ == "__main__":
    unittest.main()
