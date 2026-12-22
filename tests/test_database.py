import sqlite3
import unittest
from datetime import datetime

import database
from device_manager import (
    get_devices_data,
    is_local_ip,
    register_device,
    save_device_hostnames,
    save_devices,
)
from export_manager import create_packet_csv
from packet_search import search_packets
from tests.support import use_temporary_database


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_packet_search_export_and_device_tracking(self):
        database.save_packets(
            [
                {
                    "captured_at": "2026-09-12 12:00:00",
                    "source_ip": "192.168.1.10",
                    "destination_ip": "8.8.8.8",
                    "protocol": "UDP",
                    "source_port": 50000,
                    "destination_port": 53,
                    "packet_length": 60,
                }
            ]
        )

        result = search_packets(source_ip="192.168.1", protocol="udp", limit=10)

        self.assertEqual(result["summary"]["total_packets"], 1)

        self.assertEqual(result["packets"][0]["destination_port"], 53)

        self.assertEqual(create_packet_csv()["record_count"], 1)

        self.assertTrue(
            register_device("192.168.1.10", "AA:BB:CC:DD:EE:FF", "2026-09-12 12:00:00")
        )

        self.assertEqual(get_devices_data()["summary"]["total_devices"], 1)

    def test_cleanup_deletes_only_old_records(self):
        database.save_packets(
            [
                {
                    "captured_at": "2000-01-01 00:00:00",
                    "source_ip": "10.0.0.1",
                    "destination_ip": "10.0.0.2",
                    "protocol": "TCP",
                    "source_port": 1000,
                    "destination_port": 80,
                    "packet_length": 40,
                },
                {
                    "captured_at": "2999-01-01 00:00:00",
                    "source_ip": "10.0.0.1",
                    "destination_ip": "10.0.0.2",
                    "protocol": "TCP",
                    "source_port": 1001,
                    "destination_port": 443,
                    "packet_length": 40,
                },
            ]
        )

        register_device("192.168.1.20", seen_at="2000-01-01 00:00:00")

        register_device("192.168.1.21")

        result = database.cleanup_old_records(days=30)

        self.assertEqual(result["deleted_packets"], 1)

        self.assertEqual(result["deleted_devices"], 1)

        self.assertEqual(
            [device["ip_address"] for device in get_devices_data()["devices"]],
            ["192.168.1.21"],
        )

        self.assertEqual(database.get_packet_count(), 1)

    def test_device_packet_count_is_updated_on_save(self):
        register_device("192.168.1.30")

        packet = {
            "captured_at": "2026-09-12 12:00:00",
            "source_ip": "192.168.1.30",
            "destination_ip": "8.8.8.8",
            "protocol": "UDP",
            "source_port": 50000,
            "destination_port": 53,
            "packet_length": 60,
        }

        reply = dict(packet, source_ip="8.8.8.8", destination_ip="192.168.1.30")

        database.save_packets([packet, packet, reply])

        device = get_devices_data()["devices"][0]

        self.assertEqual(device["packet_count"], 3)

    def test_old_database_gets_packet_count_column(self):
        # packet_count sütunu olmayan eski şemayı oluşturur.
        old_database = database.get_database_path().parent / "old.db"

        connection = sqlite3.connect(old_database)

        connection.executescript(
            """
            CREATE TABLE devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL UNIQUE,
                mac_address TEXT,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );

            INSERT INTO devices (
                ip_address, first_seen, last_seen
            )
            VALUES (
                '10.0.0.7',
                '2026-09-12 12:00:00',
                '2026-09-12 12:00:00'
            );
            """
        )

        connection.close()

        database.configure_database(old_database)
        database.init_database()

        database.save_packets(
            [
                {
                    "captured_at": "2026-09-12 12:00:00",
                    "source_ip": "10.0.0.7",
                    "destination_ip": "10.0.0.8",
                    "protocol": "TCP",
                    "source_port": 1000,
                    "destination_port": 80,
                    "packet_length": 40,
                }
            ]
        )

        self.assertEqual(get_devices_data()["devices"][0]["packet_count"], 1)

    def test_missing_minutes_are_filled_with_zero(self):
        timeline = database.fill_missing_minutes(
            [
                {
                    "time_label": "2026-09-12 12:01",
                    "total_packets": 4,
                    "tcp_packets": 4,
                    "udp_packets": 0,
                    "icmp_packets": 0,
                }
            ],
            minutes=3,
            now=datetime(2026, 9, 12, 12, 3, 30),
        )

        self.assertEqual(
            [(row["time_label"], row["total_packets"]) for row in timeline],
            [
                ("2026-09-12 12:00", 0),
                ("2026-09-12 12:01", 4),
                ("2026-09-12 12:02", 0),
                ("2026-09-12 12:03", 0),
            ],
        )


class Ipv6DeviceTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_only_permanent_local_ipv6_addresses_are_devices(self):
        local = (
            "fe80::1c2a:4bff:fe11:2233",
            "fe80::1%eth0",
            "fd12:3456::21",
            "192.168.1.5",
        )
        not_local = (
            "2a02:1810::1234",  # internet (ve geçici privacy) adresleri
            "2001:db8::1",  # belge adresi
            "::1",
            "ff02::1",
            "::",
            "8.8.8.8",
            "127.0.0.1",
            "not an address",
        )

        for value in local:
            with self.subTest(value=value):
                self.assertTrue(is_local_ip(value))

        for value in not_local:
            with self.subTest(value=value):
                self.assertFalse(is_local_ip(value))

    def test_ipv6_addresses_join_the_device_with_the_same_mac(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        laptop = "3c:22:fb:7a:41:0c"
        sensor = "02:42:ac:11:00:09"

        save_devices(
            [
                {
                    "ip_address": "192.168.1.21",
                    "mac_address": laptop,
                    "seen_at": "2026-12-01 10:00:00",
                },
                # Büyük harf ve bölge eki aynı adres olarak kaydedilir.
                {
                    "ip_address": "FE80::1C2A:4BFF:FE11:2233%eth0",
                    "mac_address": laptop,
                    "seen_at": now,
                },
                {
                    "ip_address": "fe80::1c2a:4bff:fe11:2233",
                    "mac_address": laptop,
                    "seen_at": now,
                },
                {"ip_address": "fd00::21", "mac_address": laptop, "seen_at": now},
                # Yalnızca IPv6 kullanan cihazın iki adresi tek satır olur.
                {"ip_address": "fe80::9", "mac_address": sensor, "seen_at": now},
                {"ip_address": "fd00::9", "mac_address": sensor, "seen_at": now},
                # MAC adresi bilinmeyen IPv6 adresi kendi satırında kalır.
                {"ip_address": "fe80::77", "mac_address": None, "seen_at": now},
                # İnternet adresi kaydedilmez.
                {
                    "ip_address": "2a02:1810::1234",
                    "mac_address": laptop,
                    "seen_at": now,
                },
            ]
        )
        save_device_hostnames(
            [
                {
                    "ip_address": "fe80::9",
                    "mac_address": sensor,
                    "seen_at": now,
                    "hostname": "Air-Sensor",
                    "hostname_source": "mDNS",
                }
            ]
        )

        data = get_devices_data()
        devices = {device["ip_address"]: device for device in data["devices"]}

        self.assertEqual(data["summary"]["total_devices"], 3)
        self.assertEqual(set(devices), {"192.168.1.21", "fe80::9", "fe80::77"})

        laptop_row = devices["192.168.1.21"]

        self.assertEqual(
            sorted(laptop_row["ipv6_addresses"]),
            ["fd00::21", "fe80::1c2a:4bff:fe11:2233"],
        )
        # IPv6 trafiği cihazı çevrimiçi gösterir.
        self.assertEqual(laptop_row["last_seen"], now)
        self.assertEqual(laptop_row["status"], "Online")
        self.assertEqual(laptop_row["first_seen"], "2026-12-01 10:00:00")

        self.assertEqual(devices["fe80::9"]["ipv6_addresses"], ["fd00::9"])
        self.assertEqual(devices["fe80::9"]["name"], "Air-Sensor")
        self.assertEqual(devices["fe80::77"]["ipv6_addresses"], [])

    def test_domains_of_ipv6_addresses_are_shown_on_the_device(self):
        from domain_manager import get_period_start, save_domain_visits

        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        mac = "3c:22:fb:7a:41:0c"

        save_devices(
            [
                {"ip_address": "192.168.1.21", "mac_address": mac, "seen_at": now},
                {"ip_address": "fe80::21", "mac_address": mac, "seen_at": now},
            ]
        )
        save_domain_visits(
            [
                {
                    "device_ip": address,
                    "domain": domain,
                    "source": "DNS",
                    "period_start": get_period_start(now),
                    "first_seen": now,
                    "last_seen": now,
                    "hit_count": 1,
                }
                for address, domain in (
                    ("192.168.1.21", "example.org"),
                    ("fe80::21", "example.com"),
                )
            ]
        )

        device = get_devices_data()["devices"][0]

        self.assertEqual(sorted(device["top_domains"]), ["example.com", "example.org"])


if __name__ == "__main__":
    unittest.main()
