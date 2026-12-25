import unittest
from time import time
from unittest.mock import patch

from detector import (
    ALL_TRUSTED_GROUPS,
    ThreatDetector,
    format_trusted_devices,
    parse_trusted_devices,
)


class ThreatDetectorTests(unittest.TestCase):
    def setUp(self):
        self.detector = ThreatDetector()

    def test_port_scan_detection(self):
        alerts = []

        for port in range(1000, 1015):
            alerts.extend(
                self.detector.analyze_packet(
                    "10.0.0.5", "TCP", destination_port=port, tcp_flags="S"
                )
            )

        self.assertIn("PORT_SCAN", [alert["alert_type"] for alert in alerts])

    def test_udp_scan_detection(self):
        alerts = []

        for port in range(100, 110):
            alerts.extend(
                self.detector.analyze_packet(
                    "10.0.0.6",
                    "UDP",
                    destination_port=port,
                    destination_ip="10.0.0.1",
                )
            )

        self.assertEqual([alert["alert_type"] for alert in alerts].count("UDP_SCAN"), 1)

    def test_udp_replies_to_many_devices_are_not_a_scan(self):
        alerts = []

        # DNS cevapları ve farklı cihazlara giden paketler
        # aynı hedefin servis portlarını taramaz.
        for index in range(30):
            alerts.extend(
                self.detector.analyze_packet(
                    "10.0.0.53",
                    "UDP",
                    destination_port=50000 + index,
                    destination_ip="10.0.0.20",
                )
            )
            alerts.extend(
                self.detector.analyze_packet(
                    "10.0.0.53",
                    "UDP",
                    destination_port=100 + index,
                    destination_ip=f"10.0.1.{index}",
                )
            )

        self.assertNotIn("UDP_SCAN", [alert["alert_type"] for alert in alerts])

    def test_flood_rules(self):
        cases = [
            ("TCP", 80, "S", 100, "SYN_FLOOD"),
            ("ICMP", None, "", 50, "ICMP_FLOOD"),
            ("UDP", 53, "", 100, "HIGH_DNS_TRAFFIC"),
        ]

        for protocol, port, flags, count, expected_type in cases:
            detector = ThreatDetector()
            alerts = []

            for _ in range(count):
                alerts.extend(
                    detector.analyze_packet(
                        "10.0.0.8", protocol, destination_port=port, tcp_flags=flags
                    )
                )

            self.assertIn(expected_type, [alert["alert_type"] for alert in alerts])

    def test_inactive_sources_are_removed_from_memory(self):
        self.detector.analyze_packet("10.0.0.20", "ICMP")

        self.detector.analyze_packet(
            "10.0.0.21", "TCP", destination_port=22, tcp_flags="S"
        )

        self.assertIn(("10.0.0.20", None), self.detector.icmp_packets)

        # Bütün zaman pencerelerinin dolduğu
        # bir anı taklit eder.
        self.detector.cleanup_inactive_sources(current_time=time() + 3600)

        self.assertEqual(len(self.detector.icmp_packets), 0)

        self.assertEqual(len(self.detector.port_attempts), 0)

        self.assertEqual(len(self.detector.syn_packets), 0)

    def test_thresholds_can_be_set_from_environment(self):
        with patch.dict(
            "os.environ",
            {
                "NETWATCH_PORT_SCAN_PORT_LIMIT": "3",
                "NETWATCH_SYN_FLOOD_WINDOW": "invalid",
            },
        ):
            detector = ThreatDetector()

        self.assertEqual(detector.PORT_SCAN_PORT_LIMIT, 3)

        # Geçersiz değer varsayılanı değiştirmez.
        self.assertEqual(detector.SYN_FLOOD_WINDOW, ThreatDetector.SYN_FLOOD_WINDOW)

        alerts = []

        for port in (22, 80, 443):
            alerts.extend(
                detector.analyze_packet(
                    "10.0.0.9", "TCP", destination_port=port, tcp_flags="S"
                )
            )

        self.assertEqual([alert["alert_type"] for alert in alerts], ["PORT_SCAN"])

    def test_arp_spoofing_detection(self):
        self.assertIsNone(
            self.detector.analyze_arp_reply(
                "192.168.1.1", "aa:aa:aa:aa:aa:aa", current_time=1000
            )
        )

        # Aynı MAC tekrar duyurulursa sorun yoktur.
        self.assertIsNone(
            self.detector.analyze_arp_reply(
                "192.168.1.1", "AA:AA:AA:AA:AA:AA", current_time=1010
            )
        )

        alert = self.detector.analyze_arp_reply(
            "192.168.1.1", "bb:bb:bb:bb:bb:bb", current_time=1020
        )

        self.assertEqual(alert["alert_type"], "ARP_SPOOFING")

        # Uzun süre sonra gelen değişiklik
        # normal bir IP değişimi sayılır.
        self.assertIsNone(
            self.detector.analyze_arp_reply(
                "192.168.1.50", "cc:cc:cc:cc:cc:cc", current_time=1000
            )
        )

        self.assertIsNone(
            self.detector.analyze_arp_reply(
                "192.168.1.50", "dd:dd:dd:dd:dd:dd", current_time=2000
            )
        )

    def alert_types(self, packets, detector=None):
        """Paketleri (kaynak, protokol, ayarlar) olarak işler; uyarı türlerini döndürür."""

        detector = detector or self.detector
        alerts = []

        for index, (source_ip, protocol, options) in enumerate(packets):
            alerts.extend(
                detector.analyze_packet(
                    source_ip, protocol, current_time=1000 + index * 0.01, **options
                )
            )

        return [alert["alert_type"] for alert in alerts]

    def test_connections_to_many_servers_are_not_a_port_scan(self):
        # Torrent istemcisi: her eş farklı sunucuda, farklı portta.
        packets = [
            (
                "10.0.0.5",
                "TCP",
                {
                    "destination_ip": f"203.0.113.{index}",
                    "destination_port": 6881 + index * 7,
                    "tcp_flags": "S",
                },
            )
            for index in range(40)
        ]

        self.assertEqual(self.alert_types(packets), [])

    def test_port_scan_is_not_also_reported_as_syn_flood(self):
        packets = [
            (
                "10.0.0.66",
                "TCP",
                {
                    "destination_ip": "10.0.0.10",
                    "destination_port": port,
                    "tcp_flags": "S",
                },
            )
            for port in range(1, 1001)
        ]

        self.assertEqual(self.alert_types(packets), ["PORT_SCAN"])

    def test_spoofed_syn_flood_is_detected_without_a_source(self):
        alerts = []

        for index in range(ThreatDetector.SYN_FLOOD_PACKET_LIMIT):
            alerts.extend(
                self.detector.analyze_packet(
                    f"198.51.{index // 250}.{index % 250 + 1}",
                    "TCP",
                    destination_ip="10.0.0.10",
                    destination_port=80,
                    tcp_flags="S",
                    current_time=1000 + index * 0.001,
                )
            )

        self.assertEqual([alert["alert_type"] for alert in alerts], ["SYN_FLOOD"])
        self.assertIsNone(alerts[0]["source_ip"])
        self.assertIn("10.0.0.10:80", alerts[0]["message"])

    def test_ping_replies_are_not_counted_as_a_flood(self):
        requests = [("10.0.0.66", "ICMP", {})] * 60
        replies = [("10.0.0.10", "ICMP", {"icmp_response": True})] * 60

        self.assertEqual(self.alert_types(replies), [])
        self.assertEqual(self.alert_types(requests), ["ICMP_FLOOD"])

    def sweep(self, protocol, count, **options):
        """Aynı kaynaktan count farklı yerel cihaza birer paket."""

        return [
            (
                "192.168.1.66",
                protocol,
                {"destination_ip": f"192.168.1.{100 + n}", **options},
            )
            for n in range(count)
        ]

    def test_network_sweep_with_each_probe_type(self):
        probes = {
            "TCP SYN": ("TCP", {"destination_port": 445, "tcp_flags": "S"}),
            "ICMP": ("ICMP", {}),
            "UDP": ("UDP", {"destination_port": 137}),
        }

        for name, (protocol, options) in probes.items():
            with self.subTest(probe=name):
                detector = ThreatDetector()
                types = self.alert_types(self.sweep(protocol, 20, **options), detector)

                self.assertEqual(types, ["NETWORK_SWEEP"])

    def test_network_sweep_message_names_devices_and_probe_types(self):
        alerts = []

        for n in range(20):
            alerts.extend(
                self.detector.analyze_packet(
                    "192.168.1.66",
                    "ICMP",
                    destination_ip=f"192.168.1.{100 + n}",
                    current_time=1000 + n * 0.1,
                )
            )

        self.assertIn("20 different local devices", alerts[0]["message"])
        self.assertIn("(ICMP)", alerts[0]["message"])
        self.assertEqual(alerts[0]["source_ip"], "192.168.1.66")

    def test_arp_requests_count_for_a_sweep(self):
        alerts = [
            self.detector.analyze_arp_request(
                "192.168.1.66", f"192.168.1.{n}", 1000 + n * 0.01
            )
            for n in range(1, 21)
        ]

        self.assertEqual(
            [alert["alert_type"] for alert in alerts if alert], ["NETWORK_SWEEP"]
        )

    def test_arp_probes_and_announcements_are_not_a_sweep(self):
        for n in range(1, 40):
            # Adres çakışması kontrolü (RFC 5227) ve kendini duyurma.
            self.assertIsNone(
                self.detector.analyze_arp_request("0.0.0.0", f"192.168.1.{n}", 1000 + n)
            )
            self.assertIsNone(
                self.detector.analyze_arp_request(
                    f"192.168.1.{n}", f"192.168.1.{n}", 1000 + n
                )
            )

    def test_fewer_devices_or_answered_devices_are_not_a_sweep(self):
        self.assertEqual(self.alert_types(self.sweep("ICMP", 19)), [])

        # 40 cihaz, saniyede bir ping; hepsi cevap verir (ör. bir
        # izleme aracı). Yavaş tarama kuralı cevap verenleri saymaz.
        slow = ThreatDetector()
        alerts = []

        for n in range(40):
            host = f"192.168.1.{100 + n}"
            alerts.extend(
                slow.analyze_packet(
                    "192.168.1.66", "ICMP", destination_ip=host, current_time=1000 + n
                )
            )
            alerts.extend(
                slow.analyze_packet(
                    host,
                    "ICMP",
                    destination_ip="192.168.1.66",
                    current_time=1000 + n + 0.01,
                    icmp_response=True,
                )
            )

        self.assertEqual(alerts, [])

    def test_internet_and_broadcast_addresses_are_not_a_sweep(self):
        browsing = [
            (
                "192.168.1.21",
                "TCP",
                {
                    "destination_ip": f"203.0.113.{n}",
                    "destination_port": 443,
                    "tcp_flags": "S",
                },
            )
            for n in range(1, 60)
        ]
        broadcast = [
            (
                "192.168.1.21",
                "UDP",
                {"destination_ip": address, "destination_port": 137},
            )
            for address in ["192.168.1.255", "224.0.0.251", "255.255.255.255"] * 20
        ]

        self.assertEqual(self.alert_types(browsing), [])
        self.assertEqual(self.alert_types(broadcast), [])

    def test_replies_are_not_probes(self):
        replies = self.sweep("TCP", 30, destination_port=445, tcp_flags="SA")
        replies += self.sweep("ICMP", 30, icmp_response=True)
        replies += self.sweep("UDP", 30, destination_port=50000)

        self.assertEqual(self.alert_types(replies), [])

    def test_trusted_devices_are_not_reported_for_sweeps(self):
        self.detector.trusted_ips = {"192.168.1.66"}

        self.assertEqual(self.alert_types(self.sweep("ICMP", 40)), [])

        for n in range(1, 40):
            self.assertIsNone(
                self.detector.analyze_arp_request(
                    "192.168.1.66", f"192.168.1.{n}", 1000
                )
            )

    def test_ping_sweep_is_not_an_icmp_flood(self):
        # 60 farklı cihaza birer ping: flood değil, tarama.
        self.assertEqual(self.alert_types(self.sweep("ICMP", 60)), ["NETWORK_SWEEP"])

    def test_trusted_devices_raise_no_traffic_alerts(self):
        self.detector.trusted_ips = {"10.0.0.53"}

        dns_queries = [("10.0.0.53", "UDP", {"destination_port": 53})] * 200

        self.assertEqual(self.alert_types(dns_queries), [])

        # ARP spoofing güvenilir cihazlar için de kontrol edilir.
        self.detector.analyze_arp_reply("10.0.0.53", "aa:aa:aa:aa:aa:aa", 1000)

        alert = self.detector.analyze_arp_reply("10.0.0.53", "bb:bb:bb:bb:bb:bb", 1001)

        self.assertEqual(alert["alert_type"], "ARP_SPOOFING")

    def test_device_trusted_for_some_rules_is_still_checked_by_the_others(self):
        # Pi-hole yalnızca DNS kuralından muaf.
        self.detector.trusted_devices = parse_trusted_devices("10.0.0.53 dns")[0]

        dns_queries = [("10.0.0.53", "UDP", {"destination_port": 53})] * 200

        self.assertEqual(self.alert_types(dns_queries), [])

        # Ele geçirilip port taraması yaparsa yine bildirilir.
        scan = [
            ("10.0.0.53", "TCP", {"destination_port": port, "tcp_flags": "S"})
            for port in range(20, 40)
        ]

        self.assertEqual(self.alert_types(scan), ["PORT_SCAN"])

    def test_trusted_sweep_rule_also_covers_arp_requests(self):
        self.detector.trusted_devices = parse_trusted_devices("192.168.1.66 sweep")[0]

        for n in range(1, 40):
            self.assertIsNone(
                self.detector.analyze_arp_request(
                    "192.168.1.66", f"192.168.1.{n}", 1000
                )
            )

        self.detector.trusted_devices = parse_trusted_devices("192.168.1.66 dns")[0]

        alerts = [
            self.detector.analyze_arp_request("192.168.1.66", f"192.168.1.{n}", 2000)
            for n in range(1, 40)
        ]

        self.assertIn(
            "NETWORK_SWEEP", [alert["alert_type"] for alert in alerts if alert]
        )


class SlowScanTests(unittest.TestCase):
    def setUp(self):
        self.detector = ThreatDetector()

    def slow_scan(self, ports, interval, start=1000):
        alerts = []

        for index, port in enumerate(ports):
            alerts.extend(
                self.detector.analyze_packet(
                    "192.168.1.66",
                    "TCP",
                    destination_ip="192.168.1.20",
                    destination_port=port,
                    tcp_flags="S",
                    current_time=start + index * interval,
                )
            )

        return alerts

    def test_port_every_15_seconds_is_a_slow_scan(self):
        alerts = self.slow_scan(range(1, 31), 15)

        self.assertEqual([alert["alert_type"] for alert in alerts], ["PORT_SCAN"])
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertIn("slow port scan", alerts[0]["message"])
        self.assertIn("7 minutes", alerts[0]["message"])

    def test_slow_scan_is_reported_once_per_limit(self):
        # 60 port, 15 saniyede bir: 30 portta bir uyarı, her 30
        # saniyede bir değil.
        alerts = self.slow_scan(range(1, 61), 15)

        self.assertEqual(len(alerts), 2)

    def test_ports_spread_over_more_than_the_window_are_not_a_scan(self):
        # 32 saniyede bir port: 30 port 928 saniye sürer, 15
        # dakikalık pencerede en fazla 29 port bulunur.
        self.assertEqual(self.slow_scan(range(1, 41), 32), [])

    def test_fast_scan_is_not_reported_again_as_slow(self):
        alerts = self.slow_scan(range(1, 41), 0.05)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_unanswered_addresses_probed_slowly_are_a_sweep(self):
        alerts = []

        for n in range(31):
            alerts.append(
                self.detector.analyze_arp_request(
                    "192.168.1.66", f"192.168.1.{100 + n}", 1000 + n * 3
                )
            )

        alerts = [alert for alert in alerts if alert]

        self.assertEqual([alert["alert_type"] for alert in alerts], ["NETWORK_SWEEP"])
        self.assertIn("did not answer", alerts[0]["message"])

    def test_router_refreshing_devices_is_not_a_sweep(self):
        # Modem 40 cihazı dakikada bir ARP ile sorar, hepsi cevap verir.
        for round_start in (0, 60, 120):
            for n in range(40):
                time_value = 1000 + round_start + n
                host = f"192.168.1.{100 + n}"

                self.assertIsNone(
                    self.detector.analyze_arp_request("192.168.1.1", host, time_value)
                )
                self.detector.analyze_arp_reply(
                    host, f"02:00:00:00:00:{n:02x}", time_value + 0.01
                )

    def test_trusted_sweep_rule_covers_slow_sweeps(self):
        self.detector.trusted_devices = parse_trusted_devices("192.168.1.66 sweep")[0]

        for n in range(40):
            self.assertIsNone(
                self.detector.analyze_arp_request(
                    "192.168.1.66", f"192.168.1.{100 + n}", 1000 + n * 3
                )
            )

    def test_old_slow_scan_state_is_cleaned_up(self):
        self.slow_scan(range(1, 10), 15)
        self.detector.analyze_arp_request("192.168.1.66", "192.168.1.200", 1000)

        self.detector.cleanup_inactive_sources(1000 + 3600)

        self.assertEqual(self.detector.slow_port_attempts, {})
        self.assertEqual(self.detector.slow_sweep_probes, {})
        self.assertEqual(self.detector.last_heard, {})


class TrustedDeviceParsingTests(unittest.TestCase):
    def test_rules_follow_the_address(self):
        devices, error = parse_trusted_devices(
            "192.168.1.2 dns\n192.168.1.40: traffic, FLOOD\n192.168.1.5\nfe80::1 scan+sweep"
        )

        self.assertIsNone(error)
        self.assertEqual(devices["192.168.1.2"], frozenset({"dns"}))
        self.assertEqual(devices["192.168.1.40"], frozenset({"traffic", "flood"}))
        self.assertEqual(devices["192.168.1.5"], ALL_TRUSTED_GROUPS)
        self.assertEqual(devices["fe80::1"], frozenset({"scan", "sweep"}))

    def test_old_saved_lists_trust_every_rule(self):
        devices, error = parse_trusted_devices("192.168.1.5,10.0.0.53")

        self.assertIsNone(error)
        self.assertEqual(set(devices.values()), {ALL_TRUSTED_GROUPS})

    def test_entries_are_written_back_in_one_form(self):
        devices = parse_trusted_devices(
            "10.0.0.9 traffic dns\n10.0.0.2 all\n10.0.0.2 dns"
        )[0]

        self.assertEqual(
            format_trusted_devices(devices), ["10.0.0.2", "10.0.0.9 dns traffic"]
        )
        self.assertEqual(
            parse_trusted_devices(format_trusted_devices(devices))[0], devices
        )

    def test_invalid_entries_are_explained(self):
        for value, expected in (
            ("dns 192.168.1.2", "before the rule"),
            ("192.168.1.2 dsn", "not a valid IP address or rule"),
            ("192.168.1.300", "not a valid IP address"),
            (5, "Must be a list"),
        ):
            with self.subTest(value=value):
                devices, error = parse_trusted_devices(value)

                self.assertEqual(devices, {})
                self.assertIn(expected, error)


if __name__ == "__main__":
    unittest.main()
