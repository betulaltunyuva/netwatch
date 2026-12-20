import unittest
from time import time
from unittest.mock import patch

from detector import ThreatDetector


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

        self.assertIn("10.0.0.20", self.detector.icmp_packets)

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

    def test_trusted_devices_raise_no_traffic_alerts(self):
        self.detector.trusted_ips = {"10.0.0.53"}

        dns_queries = [("10.0.0.53", "UDP", {"destination_port": 53})] * 200

        self.assertEqual(self.alert_types(dns_queries), [])

        # ARP spoofing güvenilir cihazlar için de kontrol edilir.
        self.detector.analyze_arp_reply("10.0.0.53", "aa:aa:aa:aa:aa:aa", 1000)

        alert = self.detector.analyze_arp_reply("10.0.0.53", "bb:bb:bb:bb:bb:bb", 1001)

        self.assertEqual(alert["alert_type"], "ARP_SPOOFING")


if __name__ == "__main__":
    unittest.main()
