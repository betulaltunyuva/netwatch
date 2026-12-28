import unittest
from unittest.mock import patch

from sniffer import SCAPY_AVAILABLE, NetworkMonitor


class NetworkMonitorTests(unittest.TestCase):
    def test_sample_mode_summary(self):
        monitor = NetworkMonitor()

        monitor.activate_sample_mode("Test capture failure.")

        summary = monitor.get_summary()

        self.assertEqual(summary["data_mode"], "sample")

        self.assertEqual(summary["total_packets"], 48)

        self.assertEqual(summary["tcp_packets"], 6)

        self.assertEqual(summary["udp_packets"], 42)

        self.assertEqual(len(summary["recent_packets"]), 10)

    def test_pending_records_are_written_as_one_batch(self):
        monitor = NetworkMonitor()

        monitor.pending_packets = [{"id": 1}, {"id": 2}]

        monitor.pending_alerts = [{"id": 3}]

        with (
            patch("capture.records.save_packets") as save_packets,
            patch("capture.records.save_alerts") as save_alerts,
        ):
            saved_count = monitor.flush_database(force=True)

        self.assertEqual(saved_count, 2)

        save_packets.assert_called_once_with([{"id": 1}, {"id": 2}])

        save_alerts.assert_called_once_with([{"id": 3}])

        self.assertEqual(monitor.pending_packets, [])

        self.assertEqual(monitor.pending_alerts, [])

    def test_failed_capture_thread_switches_to_sample_mode(self):
        class FailingSniffer:
            def __init__(self, **options):
                self.options = options
                self.thread = None

            def start(self):
                pass

            def join(self, timeout=None):
                # Scapy, thread içindeki hatayı
                # join() sırasında fırlatır.
                raise OSError("Npcap is not installed")

        monitor = NetworkMonitor(interface="Ethernet")

        with (
            patch("sniffer.SCAPY_AVAILABLE", True),
            patch("sniffer.AsyncSniffer", FailingSniffer, create=True),
        ):
            started = monitor.start()

        self.assertFalse(started)

        self.assertEqual(monitor.sniffer.options["iface"], "Ethernet")

        summary = monitor.get_summary()

        self.assertEqual(summary["data_mode"], "sample")

        self.assertIn("Npcap is not installed", " ".join(summary["alerts"]))

    def test_broken_packet_does_not_stop_capture(self):
        class BrokenPacket:
            def haslayer(self, layer):
                raise ValueError("Malformed packet")

        monitor = NetworkMonitor()

        # Hata dışarı fırlatılırsa Scapy
        # yakalamayı tamamen durdurur.
        monitor.process_packet(BrokenPacket())

        summary = monitor.get_summary()

        self.assertEqual(summary["skipped_packets"], 1)

        self.assertIn("1 packets could not be processed", " ".join(summary["alerts"]))

    def test_stopped_capture_thread_is_reported(self):
        class StoppedThread:
            def is_alive(self):
                return False

        class StoppedSniffer:
            thread = StoppedThread()
            exception = OSError("Adapter disconnected")

        monitor = NetworkMonitor()
        monitor.sniffer = StoppedSniffer()
        monitor.running = True

        summary = monitor.get_summary()

        self.assertEqual(summary["data_mode"], "unavailable")

        self.assertIn("Adapter disconnected", " ".join(summary["alerts"]))


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed.")
class PacketProcessingTests(unittest.TestCase):
    def test_ipv6_packets_are_processed(self):
        from scapy.all import TCP, Ether, ICMPv6EchoRequest, IPv6

        monitor = NetworkMonitor()

        packets = [
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / TCP(sport=50000, dport=443, flags="S"),
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IPv6(src="2001:db8::1", dst="2001:db8::2")
            / ICMPv6EchoRequest(),
        ]

        for packet in packets:
            monitor.process_packet(packet)

        summary = monitor.get_summary()

        self.assertEqual(summary["total_packets"], 2)
        self.assertEqual(summary["tcp_packets"], 1)
        self.assertEqual(summary["icmp_packets"], 1)
        self.assertEqual(summary["skipped_packets"], 0)

        self.assertEqual(monitor.pending_packets[0]["source_ip"], "2001:db8::1")

        self.assertEqual(monitor.pending_packets[0]["destination_port"], 443)

        # Belge (internet) adresi cihaz olarak kaydedilmez.
        self.assertEqual(monitor.pending_devices, {})

    def test_local_ipv6_sources_are_tracked_as_devices(self):
        from scapy.all import Ether, ICMPv6ND_NS, IPv6

        monitor = NetworkMonitor()

        # Komşu keşfi (NDP): yerel IPv6 cihazları kendini böyle gösterir.
        monitor.process_packet(
            Ether(src="3c:22:fb:7a:41:0c", dst="33:33:ff:00:00:01")
            / IPv6(src="fe80::1c2a:4bff:fe11:2233", dst="ff02::1:ff00:1")
            / ICMPv6ND_NS(tgt="fe80::1")
        )

        self.assertEqual(
            monitor.pending_devices["fe80::1c2a:4bff:fe11:2233"]["mac_address"],
            "3c:22:fb:7a:41:0c",
        )

    def test_arp_spoofing_alert_is_queued(self):
        from scapy.all import ARP, Ether

        monitor = NetworkMonitor()

        replies = [
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=2, psrc="192.168.1.1", hwsrc="aa:aa:aa:aa:aa:aa"),
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / ARP(op=2, psrc="192.168.1.1", hwsrc="bb:bb:bb:bb:bb:bb"),
        ]

        for packet in replies:
            monitor.process_packet(packet)

        self.assertEqual(
            [alert["alert_type"] for alert in monitor.pending_alerts], ["ARP_SPOOFING"]
        )

        # ARP paketleri IP trafiği olarak sayılmaz.
        self.assertEqual(monitor.get_summary()["total_packets"], 0)

    def advertise(
        self, monitor, mac, seconds=0, override=1, hop_limit=255, option=True
    ):
        """fe80::1 adresini verilen MAC ile duyuran bir NDP paketi işler."""

        from scapy.all import Ether, ICMPv6ND_NA, ICMPv6NDOptDstLLAddr, IPv6

        packet = (
            Ether(src=mac, dst="33:33:00:00:00:01")
            / IPv6(src="fe80::1", dst="ff02::1", hlim=hop_limit)
            / ICMPv6ND_NA(tgt="fe80::1", O=override)
        )

        if option:
            packet = packet / ICMPv6NDOptDstLLAddr(lladdr=mac)

        packet.time = 1_800_000_000 + seconds
        monitor.process_packet(packet)

    def spoofing_alerts(self, monitor):
        self.assertEqual(monitor.skipped_packets, 0)
        self.assertIsNone(monitor.detector_error)

        return [alert["alert_type"] for alert in monitor.pending_alerts]

    def test_ipv6_neighbor_spoofing_alert_is_queued(self):
        monitor = NetworkMonitor()

        self.advertise(monitor, "aa:aa:aa:aa:aa:aa")
        self.assertEqual(self.spoofing_alerts(monitor), [])

        self.advertise(monitor, "bb:bb:bb:bb:bb:bb", seconds=2)
        self.assertEqual(self.spoofing_alerts(monitor), ["NDP_SPOOFING"])

        alert = monitor.pending_alerts[0]

        self.assertEqual(alert["source_ip"], "fe80::1")
        self.assertIn("AA:AA:AA:AA:AA:AA to BB:BB:BB:BB:BB:BB", alert["message"])
        # ARP'den farklı olarak NDP paketleri IP trafiğidir ve sayılır.
        self.assertEqual(monitor.get_summary()["icmp_packets"], 2)

    def test_harmless_neighbor_advertisements_raise_no_alert(self):
        for name, options in (
            ("same MAC", {"mac": "aa:aa:aa:aa:aa:aa"}),
            ("no override flag", {"mac": "bb:bb:bb:bb:bb:bb", "override": 0}),
            ("not from this network", {"mac": "bb:bb:bb:bb:bb:bb", "hop_limit": 64}),
            ("no MAC in it", {"mac": "bb:bb:bb:bb:bb:bb", "option": False}),
            ("much later", {"mac": "bb:bb:bb:bb:bb:bb", "seconds": 300}),
        ):
            with self.subTest(name):
                monitor = NetworkMonitor()
                self.advertise(monitor, "aa:aa:aa:aa:aa:aa")
                self.advertise(monitor, **{"seconds": 2, **options})

                self.assertEqual(self.spoofing_alerts(monitor), [])

    def test_neighbor_advertisements_are_replies_not_probes(self):
        from scapy.all import ICMPv6ND_NA, ICMPv6ND_NS, IPv6

        from capture.packets import is_icmp_response

        self.assertTrue(is_icmp_response(IPv6() / ICMPv6ND_NA()))
        self.assertFalse(is_icmp_response(IPv6() / ICMPv6ND_NS()))

    def test_arp_requests_are_checked_for_network_sweeps(self):
        from scapy.all import ARP, Ether

        monitor = NetworkMonitor()

        for host in range(1, 25):
            monitor.process_packet(
                Ether(src="de:ad:be:ef:00:66", dst="ff:ff:ff:ff:ff:ff")
                / ARP(op=1, psrc="192.168.1.66", pdst=f"192.168.1.{host}")
            )

        self.assertEqual(
            [alert["alert_type"] for alert in monitor.pending_alerts], ["NETWORK_SWEEP"]
        )
        self.assertIsNone(monitor.detector_error)

    def test_domains_and_hostnames_are_collected(self):
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw
        from scapy.layers.dhcp import BOOTP, DHCP

        from tests.test_domains import build_client_hello

        monitor = NetworkMonitor()

        packets = [
            # Aynı alan adı önce DNS ile sorulur, sonra HTTPS ile bağlanılır.
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="192.168.1.1")
            / UDP(sport=51000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="www.example.com")),
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="203.0.113.10")
            / TCP(sport=50000, dport=443, flags="PA")
            / Raw(build_client_hello("www.example.com")),
            Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff")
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
            ),
        ]

        with patch("capture.records.save_devices", return_value=1):
            for packet in packets:
                monitor.process_packet(Ether(bytes(packet)))

        self.assertEqual(monitor.skipped_packets, 0)

        visits = list(monitor.pending_domains.values())

        self.assertEqual(len(visits), 1)
        self.assertEqual(visits[0]["device_ip"], "192.168.1.5")
        self.assertEqual(visits[0]["domain"], "www.example.com")
        self.assertEqual(visits[0]["hit_count"], 2)
        self.assertEqual(visits[0]["source"], "TLS")

        # Son alan adları listesinde aynı ziyaret bir kez görünür.
        recent_domains = monitor.get_summary()["recent_domains"]

        self.assertEqual(len(recent_domains), 1)
        self.assertEqual(recent_domains[0]["source"], "TLS")

        self.assertEqual(
            monitor.pending_hostnames["192.168.1.40"]["hostname"], "DESKTOP-ABC"
        )

        # Kayıt fonksiyonlarının hepsi taklit edilir; test
        # gerçek data/netwatch.db dosyasına yazmamalıdır.
        with (
            patch("capture.records.save_devices", return_value=1),
            patch("capture.records.find_new_devices", return_value=[]),
            patch("capture.records.save_packets"),
            patch("capture.records.save_alerts"),
            patch("capture.records.save_domain_visits") as save_domain_visits,
            patch("capture.records.save_device_hostnames") as save_device_hostnames,
        ):
            monitor.flush_database(force=True)

        save_domain_visits.assert_called_once_with(visits)

        self.assertEqual(
            save_device_hostnames.call_args[0][0][0]["hostname"], "DESKTOP-ABC"
        )

        self.assertEqual(monitor.pending_domains, {})
        self.assertEqual(monitor.pending_hostnames, {})

    def test_icmp_replies_and_errors_are_recognized(self):
        from scapy.all import (
            ICMP,
            IP,
            Ether,
            ICMPv6DestUnreach,
            ICMPv6EchoReply,
            ICMPv6EchoRequest,
            IPv6,
        )

        from capture.packets import is_icmp_response

        BROADCAST = "ff:ff:ff:ff:ff:ff"

        def ipv4(icmp_type):
            return (
                Ether(dst=BROADCAST)
                / IP(src="10.0.0.1", dst="10.0.0.2")
                / ICMP(type=icmp_type)
            )

        def ipv6(layer):
            return (
                Ether(dst=BROADCAST)
                / IPv6(src="2001:db8::1", dst="2001:db8::2")
                / layer
            )

        self.assertFalse(is_icmp_response(ipv4(8)))
        self.assertTrue(is_icmp_response(ipv4(0)))
        self.assertTrue(is_icmp_response(ipv4(3)))
        self.assertFalse(is_icmp_response(ipv6(ICMPv6EchoRequest())))
        self.assertTrue(is_icmp_response(ipv6(ICMPv6EchoReply())))
        self.assertTrue(is_icmp_response(ipv6(ICMPv6DestUnreach())))

    def test_detection_uses_the_capture_time(self):
        from scapy.all import IP, TCP, Ether

        monitor = NetworkMonitor()

        # 15 port 20 saniyeye yayılmış: işlenme anı değil,
        # paketlerin yakalanma zamanı esas alınır.
        for index in range(15):
            packet = (
                Ether(dst="ff:ff:ff:ff:ff:ff")
                / IP(src="10.0.0.66", dst="10.0.0.10")
                / TCP(sport=40000, dport=1000 + index, flags="S")
            )
            packet.time = 1_000_000 + index * 1.5
            monitor.process_packet(packet)

        self.assertEqual(monitor.pending_alerts, [])
        self.assertEqual(monitor.skipped_packets, 0)


if __name__ == "__main__":
    unittest.main()
