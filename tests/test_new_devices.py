import unittest
from datetime import datetime
from unittest.mock import patch

from config import NetWatchConfig
from database import get_connection
from device_manager import (
    create_new_device_alert,
    find_new_devices,
    register_device,
)
from sniffer import NetworkMonitor
from tests.support import use_temporary_database

NOW = datetime(2026, 12, 25, 12, 0, 0)
LONG_AGO = "2026-12-20 09:00:00"


def device(ip_value, mac_address, seen_at="2026-12-25 12:00:00"):
    return {"ip_address": ip_value, "mac_address": mac_address, "seen_at": seen_at}


class FindNewDevicesTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_first_run_does_not_report_every_device(self):
        # Cihaz listesi boş: ağdaki her cihaz "yeni" görünürdü.
        self.assertEqual(
            find_new_devices([device("192.168.1.20", "3C:22:FB:00:00:20")], now=NOW), []
        )

        # Liste 30 dakikadan kısa süredir tutuluyor.
        register_device("192.168.1.10", "3C:22:FB:00:00:10", "2026-12-25 11:45:00")

        self.assertEqual(
            find_new_devices([device("192.168.1.20", "3C:22:FB:00:00:20")], now=NOW), []
        )

    def test_unknown_mac_is_new_after_learning(self):
        register_device("192.168.1.10", "3C:22:FB:00:00:10", LONG_AGO)

        new_devices = find_new_devices(
            [
                device("192.168.1.10", "3C:22:FB:00:00:10"),
                device("192.168.1.20", "3c:22:fb:00:00:20"),
            ],
            now=NOW,
        )

        self.assertEqual(
            new_devices,
            [device("192.168.1.20", "3C:22:FB:00:00:20")],
        )

    def test_device_is_recognized_by_mac_not_ip(self):
        register_device("192.168.1.10", "3C:22:FB:00:00:10", LONG_AGO)

        # DHCP ile IP adresi değişen cihaz yeni değildir.
        self.assertEqual(
            find_new_devices([device("192.168.1.99", "3C:22:FB:00:00:10")], now=NOW), []
        )

        # Eski bir IP adresini alan başka bir cihaz yenidir.
        new_devices = find_new_devices(
            [device("192.168.1.10", "3C:22:FB:00:00:77")], now=NOW
        )

        self.assertEqual(
            [item["mac_address"] for item in new_devices], ["3C:22:FB:00:00:77"]
        )

    def test_one_device_with_several_addresses_is_reported_once(self):
        register_device("192.168.1.10", "3C:22:FB:00:00:10", LONG_AGO)

        new_devices = find_new_devices(
            [
                device("192.168.1.30", "3C:22:FB:00:00:30"),
                device("fd00::30", "3C:22:FB:00:00:30"),
                device("192.168.1.31", None),
                device("8.8.8.8", "3C:22:FB:00:00:31"),
            ],
            now=NOW,
        )

        self.assertEqual(new_devices, [device("192.168.1.30", "3C:22:FB:00:00:30")])


class NewDeviceAlertTests(unittest.TestCase):
    def test_alert_names_the_device(self):
        alert = create_new_device_alert(
            device("192.168.1.30", "3C:22:FB:00:00:30"), hostname="Living-Room-TV"
        )

        self.assertEqual(alert["alert_type"], "NEW_DEVICE")
        self.assertEqual(alert["severity"], "MEDIUM")
        self.assertEqual(alert["source_ip"], "192.168.1.30")
        self.assertIn("Living-Room-TV", alert["message"])
        self.assertIn("3C:22:FB:00:00:30", alert["message"])

    def test_private_mac_is_low_severity(self):
        alert = create_new_device_alert(device("192.168.1.31", "DA:A1:19:00:00:31"))

        self.assertEqual(alert["severity"], "LOW")
        self.assertIn("private MAC address", alert["message"])


class MonitorNewDeviceTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        register_device("192.168.1.10", "3C:22:FB:00:00:10", LONG_AGO)

    def flush(self, monitor, *devices):
        for item in devices:
            monitor.pending_devices[item["ip_address"]] = item

        monitor.flush_database(force=True)

    def saved_alert_types(self):
        with get_connection() as connection:
            return [
                row[0]
                for row in connection.execute(
                    "SELECT alert_type FROM alerts ORDER BY id"
                )
            ]

    def test_new_device_is_reported_once(self):
        monitor = NetworkMonitor()

        self.flush(monitor, device("192.168.1.30", "3C:22:FB:00:00:30"))
        self.flush(monitor, device("192.168.1.30", "3C:22:FB:00:00:30"))

        self.assertEqual(self.saved_alert_types(), ["NEW_DEVICE"])
        self.assertEqual(monitor.security_alerts[0]["alert_type"], "NEW_DEVICE")
        self.assertIsNone(monitor.device_error)

    def test_hostname_from_the_same_batch_is_used(self):
        monitor = NetworkMonitor()
        monitor.pending_hostnames["192.168.1.30"] = {
            "ip_address": "192.168.1.30",
            "hostname": "Kitchen-Speaker",
            "hostname_source": "DHCP",
            "mac_address": "3C:22:FB:00:00:30",
            "seen_at": "2026-12-25 12:00:00",
        }

        self.flush(monitor, device("192.168.1.30", "3C:22:FB:00:00:30"))

        self.assertIn("Kitchen-Speaker", monitor.security_alerts[0]["message"])

    def test_alerts_can_be_turned_off(self):
        monitor = NetworkMonitor(new_device_alerts=False)

        self.flush(monitor, device("192.168.1.30", "3C:22:FB:00:00:30"))

        self.assertEqual(self.saved_alert_types(), [])

    def test_no_alert_when_the_device_could_not_be_saved(self):
        monitor = NetworkMonitor()

        with patch("capture.records.save_devices", side_effect=OSError("disk full")):
            self.flush(monitor, device("192.168.1.30", "3C:22:FB:00:00:30"))

        self.assertEqual(self.saved_alert_types(), [])
        self.assertEqual(list(monitor.security_alerts), [])


class NewDeviceSettingTests(unittest.TestCase):
    def test_environment_variable_turns_alerts_off(self):
        self.assertTrue(NetWatchConfig.from_environment({}).new_device_alerts)
        self.assertFalse(
            NetWatchConfig.from_environment(
                {"NETWATCH_NEW_DEVICE_ALERTS": "0"}
            ).new_device_alerts
        )


if __name__ == "__main__":
    unittest.main()
