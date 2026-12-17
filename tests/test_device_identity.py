import importlib.util
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest.mock import patch

import database

from device_identity import (
    describe_vendor,
    extract_hostnames,
    get_mac_vendor,
    is_randomized_mac,
    normalize_hostname
)

from device_manager import (
    get_devices_data,
    register_device,
    save_device_hostnames
)

from domain_manager import get_period_start, save_domain_visits


SCAPY_AVAILABLE = (
    importlib.util.find_spec("scapy") is not None
)

BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


class DeviceIdentityTests(unittest.TestCase):
    def test_randomized_mac_detection(self):
        self.assertTrue(is_randomized_mac("DA:A1:19:00:00:01"))
        self.assertTrue(is_randomized_mac("02:11:22:33:44:55"))
        self.assertFalse(is_randomized_mac("3C:22:FB:00:00:01"))
        self.assertFalse(is_randomized_mac(None))
        self.assertFalse(is_randomized_mac("not-a-mac"))

    @unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed.")
    def test_vendor_lookup(self):
        self.assertEqual(
            get_mac_vendor("3c:22:fb:00:00:01"),
            "Apple, Inc."
        )

        self.assertIsNone(get_mac_vendor("AA:BB:CC:DD:EE:FF"))
        self.assertIsNone(get_mac_vendor(None))

        self.assertEqual(
            describe_vendor("02:11:22:33:44:55"),
            "Private (randomized) MAC"
        )

    def test_normalize_hostname(self):
        cases = {
            b"Betuls-iPhone.local.": "Betuls-iPhone",
            "DESKTOP-ABC": "DESKTOP-ABC",
            "  <script>x</script> ": "scriptxscript",
            "": None,
            None: None,
            "x" * 100: "x" * 63,
        }

        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(
                    normalize_hostname(value),
                    expected
                )


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed.")
class HostnamePacketTests(unittest.TestCase):
    def test_dhcp_request_hostname(self):
        from scapy.all import IP, UDP, Ether
        from scapy.layers.dhcp import BOOTP, DHCP

        packet = Ether(
            bytes(
                Ether(src="aa:bb:cc:dd:ee:01", dst=BROADCAST_MAC)
                / IP(src="0.0.0.0", dst="255.255.255.255")
                / UDP(sport=68, dport=67)
                / BOOTP(chaddr=bytes.fromhex("aabbccddee01"))
                / DHCP(
                    options=[
                        ("message-type", "request"),
                        ("requested_addr", "192.168.1.40"),
                        ("hostname", b"DESKTOP-ABC"),
                        "end",
                    ]
                )
            )
        )

        self.assertEqual(
            extract_hostnames(packet),
            [("192.168.1.40", "DESKTOP-ABC", "DHCP", "AA:BB:CC:DD:EE:01")]
        )

    def test_mdns_announcement_hostname(self):
        from scapy.all import DNS, DNSRR, IP, UDP, Ether

        packet = Ether(
            bytes(
                Ether(dst=BROADCAST_MAC)
                / IP(src="192.168.1.9", dst="224.0.0.251")
                / UDP(sport=5353, dport=5353)
                / DNS(
                    qr=1,
                    aa=1,
                    an=[
                        DNSRR(
                            rrname="Living-Room-TV._googlecast._tcp.local.",
                            type="TXT",
                            rdata=b"id=1"
                        ),
                        DNSRR(
                            rrname="Betuls-iPhone.local.",
                            type="A",
                            rdata="192.168.1.9"
                        ),
                    ]
                )
            )
        )

        self.assertEqual(
            extract_hostnames(packet),
            [("192.168.1.9", "Betuls-iPhone", "mDNS", None)]
        )


class DeviceNameStorageTests(unittest.TestCase):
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

    def test_devices_include_name_vendor_and_top_domains(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        register_device("192.168.1.9", "3C:22:FB:00:00:01", now)
        register_device("192.168.1.20", "02:11:22:33:44:55", now)

        saved = save_device_hostnames(
            [
                {
                    "ip_address": "192.168.1.9",
                    "hostname": "Betuls-iPhone",
                    "hostname_source": "mDNS",
                    "mac_address": None,
                    "seen_at": now,
                },
                # Genel internet adresleri cihaz listesine eklenmez.
                {
                    "ip_address": "8.8.8.8",
                    "hostname": "server",
                    "hostname_source": "DHCP",
                    "mac_address": None,
                    "seen_at": now,
                },
            ]
        )

        self.assertEqual(saved, 1)

        save_domain_visits(
            [
                {
                    "device_ip": "192.168.1.9",
                    "domain": "www.example.com",
                    "source": "TLS",
                    "period_start": get_period_start(now),
                    "first_seen": now,
                    "last_seen": now,
                    "hit_count": 5,
                }
            ]
        )

        with patch(
            "domain_manager.get_this_computer",
            return_value={"hostname": "MY-PC", "addresses": frozenset()}
        ):
            devices = {
                device["ip_address"]: device
                for device in get_devices_data()["devices"]
            }

        iphone = devices["192.168.1.9"]

        self.assertEqual(iphone["name"], "Betuls-iPhone")
        self.assertEqual(iphone["hostname_source"], "mDNS")
        self.assertEqual(iphone["top_domains"], ["www.example.com"])

        # Ad duyurusundaki boş MAC mevcut MAC'i silmez.
        self.assertEqual(iphone["mac_address"], "3C:22:FB:00:00:01")

        if SCAPY_AVAILABLE:
            self.assertEqual(iphone["vendor"], "Apple, Inc.")

        phone = devices["192.168.1.20"]

        self.assertTrue(phone["randomized_mac"])
        self.assertEqual(phone["name"], "Private (randomized) MAC device")
        self.assertEqual(phone["top_domains"], [])

    def test_this_computer_is_marked(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        register_device("192.168.1.30", None, now)

        this_computer = {
            "hostname": "MY-PC",
            "addresses": frozenset({"192.168.1.30"}),
        }

        with (
            patch("domain_manager.get_this_computer", return_value=this_computer),
            patch("device_manager.get_this_computer", return_value=this_computer),
        ):
            device = get_devices_data()["devices"][0]

        self.assertTrue(device["is_this_computer"])
        self.assertEqual(device["name"], "MY-PC (this computer)")


if __name__ == "__main__":
    unittest.main()
