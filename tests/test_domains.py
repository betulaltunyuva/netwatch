import csv
import importlib.util
import unittest
from datetime import datetime, timedelta
from io import StringIO
from unittest import mock

import database
from device_manager import save_device_hostnames
from domain_extractor import (
    ClientHelloBuffer,
    DomainExtractor,
    extract_http_host,
    extract_tls_sni,
    normalize_domain,
)
from domain_manager import (
    get_domains_data,
    get_period_start,
    get_top_domains_by_device,
    save_domain_visits,
)
from export_manager import create_domain_csv
from tests.support import use_temporary_database

SCAPY_AVAILABLE = importlib.util.find_spec("scapy") is not None


def build_client_hello(server_name, padding_length=0):
    """
    Test için bir TLS ClientHello mesajı oluşturur.

    padding_length verilirse SNI'dan önce bir dolgu
    uzantısı eklenir; böylece SNI mesajın sonuna düşer
    (güncel tarayıcılardaki büyük ClientHello gibi).
    """

    name = server_name.encode("ascii")

    sni_body = (
        (len(name) + 3).to_bytes(2, "big")
        + b"\x00"
        + len(name).to_bytes(2, "big")
        + name
    )

    sni_extension = b"\x00\x00" + len(sni_body).to_bytes(2, "big") + sni_body

    extensions = sni_extension

    if padding_length:
        extensions = (
            b"\x00\x15"
            + padding_length.to_bytes(2, "big")
            + b"\x00" * padding_length
            + sni_extension
        )

    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x20"
        + b"\x22" * 32
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + len(extensions).to_bytes(2, "big")
        + extensions
    )

    handshake = b"\x01" + len(body).to_bytes(3, "big") + body

    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


class DomainParsingTests(unittest.TestCase):
    def test_normalize_domain(self):
        cases = {
            "WWW.Example.COM.": "www.example.com",
            b"api.example.org": "api.example.org",
            "localhost": None,
            "192.168.1.1": None,
            "1.1.168.192.in-addr.arpa": None,
            "printer.local": None,
            "bad domain.com": None,
            "-bad.example.com": None,
            "": None,
            None: None,
        }

        for value, expected in cases.items():
            with self.subTest(value=value):
                self.assertEqual(normalize_domain(value), expected)

    def test_tls_sni_is_read_from_client_hello(self):
        self.assertEqual(
            extract_tls_sni(build_client_hello("www.example.com")), "www.example.com"
        )

    def test_invalid_or_truncated_tls_data_is_ignored(self):
        client_hello = build_client_hello("www.example.com")

        for data in (
            b"",
            b"not tls",
            client_hello[:20],
            client_hello[:-5],
            b"\x16\x03\x01\xff\xff\x01" + b"\xff" * 100,
        ):
            with self.subTest(data=data[:10]):
                self.assertIsNone(extract_tls_sni(data))

    def test_split_client_hello_is_reassembled(self):
        buffer = ClientHelloBuffer()

        client_hello = build_client_hello("video.example.net", padding_length=1500)

        flow_key = ("192.168.1.5", 50000, "203.0.113.10", 443)

        self.assertIsNone(
            buffer.extract_sni(flow_key, client_hello[:1000], current_time=100)
        )

        self.assertEqual(
            buffer.extract_sni(flow_key, client_hello[1000:], current_time=100.1),
            "video.example.net",
        )

        self.assertEqual(len(buffer.flows), 0)

    def test_expired_partial_client_hello_is_dropped(self):
        buffer = ClientHelloBuffer()

        client_hello = build_client_hello("video.example.net", padding_length=1500)

        flow_key = ("192.168.1.5", 50000, "203.0.113.10", 443)

        buffer.extract_sni(flow_key, client_hello[:1000], current_time=100)

        self.assertIsNone(
            buffer.extract_sni(flow_key, client_hello[1000:], current_time=200)
        )

    def test_http_host_header(self):
        self.assertEqual(
            extract_http_host(
                b"GET /index.html HTTP/1.1\r\n"
                b"User-Agent: test\r\n"
                b"Host: Shop.Example.com:8080\r\n\r\n"
            ),
            "shop.example.com",
        )

        self.assertIsNone(extract_http_host(b"HTTP/1.1 200 OK\r\nHost: x.com\r\n\r\n"))


@unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed.")
class DomainExtractorPacketTests(unittest.TestCase):
    def setUp(self):
        self.extractor = DomainExtractor()

    def extract(self, packet):
        from scapy.all import IP, TCP, UDP, Ether

        packet = Ether(bytes(packet))
        layer = packet[TCP] if packet.haslayer(TCP) else packet[UDP]

        return self.extractor.extract(
            packet, packet[IP].src, packet[IP].dst, int(layer.sport), int(layer.dport)
        )

    def test_dns_query_tls_and_http_packets(self):
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, Ether, Raw

        dns_query = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="192.168.1.1")
            / UDP(sport=51000, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="www.example.com"))
        )

        tls_packet = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="203.0.113.10")
            / TCP(sport=50000, dport=443, flags="PA")
            / Raw(build_client_hello("cdn.example.org"))
        )

        http_packet = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="203.0.113.11")
            / TCP(sport=50001, dport=80, flags="PA")
            / Raw(b"GET / HTTP/1.1\r\nHost: example.net\r\n\r\n")
        )

        self.assertEqual(self.extract(dns_query), [("www.example.com", "DNS")])

        self.assertEqual(self.extract(tls_packet), [("cdn.example.org", "TLS")])

        self.assertEqual(self.extract(http_packet), [("example.net", "HTTP")])

    def test_dns_responses_and_mdns_are_ignored(self):
        from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, Ether

        dns_response = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.1", dst="192.168.1.5")
            / UDP(sport=53, dport=51000)
            / DNS(
                qr=1,
                qd=DNSQR(qname="www.example.com"),
                an=DNSRR(rrname="www.example.com", rdata="203.0.113.10"),
            )
        )

        mdns_query = (
            Ether(dst="ff:ff:ff:ff:ff:ff")
            / IP(src="192.168.1.5", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(qd=DNSQR(qname="_googlecast._tcp.local"))
        )

        self.assertEqual(self.extract(dns_response), [])
        self.assertEqual(self.extract(mdns_query), [])


class DomainStorageTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def create_visit(self, device_ip, domain, source, seen_at, hits=1):
        return {
            "device_ip": device_ip,
            "domain": domain,
            "source": source,
            "period_start": get_period_start(seen_at),
            "first_seen": seen_at,
            "last_seen": seen_at,
            "hit_count": hits,
        }

    def test_visits_are_aggregated_and_filtered(self):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        save_domain_visits(
            [
                self.create_visit("192.168.1.5", "www.example.com", "DNS", now, 3),
                self.create_visit("192.168.1.6", "www.example.com", "TLS", now, 2),
                self.create_visit("192.168.1.5", "example.org", "TLS", now, 1),
            ]
        )

        # Aynı saat için ikinci kayıt mevcut satırı artırır.
        save_domain_visits(
            [
                self.create_visit("192.168.1.5", "www.example.com", "DNS", now, 4),
            ]
        )

        result = get_domains_data(minutes=60)

        self.assertEqual(result["summary"]["unique_domains"], 2)
        self.assertEqual(result["summary"]["active_devices"], 2)
        self.assertEqual(result["summary"]["total_hits"], 10)

        top_domain = result["domains"][0]

        self.assertEqual(top_domain["domain"], "www.example.com")
        self.assertEqual(top_domain["hits"], 9)
        self.assertEqual(top_domain["devices"], 2)
        self.assertEqual(top_domain["sources"], ["DNS", "TLS"])

        filtered = get_domains_data(
            minutes=60, device_ip="192.168.1.6", search="EXAMPLE"
        )

        self.assertEqual(
            [item["domain"] for item in filtered["domains"]], ["www.example.com"]
        )

        # Cihaz listesi filtreden etkilenmez.
        self.assertEqual(len(filtered["devices"]), 2)

        self.assertEqual(
            get_top_domains_by_device(per_device=1),
            {
                "192.168.1.5": ["www.example.com"],
                "192.168.1.6": ["www.example.com"],
            },
        )

    def test_old_visits_are_outside_range_and_cleaned_up(self):
        old_time = (datetime.now() - timedelta(days=40)).strftime("%Y-%m-%d %H:%M:%S")

        save_domain_visits(
            [
                self.create_visit("192.168.1.5", "old.example.com", "DNS", old_time),
            ]
        )

        self.assertEqual(
            get_domains_data(minutes=43200)["summary"]["unique_domains"], 0
        )

        result = database.cleanup_old_records(days=30)

        self.assertEqual(result["deleted_domains"], 1)

    def test_invalid_range_uses_default(self):
        self.assertEqual(get_domains_data(minutes="abc")["minutes"], 1440)

        self.assertEqual(get_domains_data(minutes=999999)["minutes"], 1440)


class DomainCsvTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def visit(self, device_ip, domain, source, seen_at, hits):
        return {
            "device_ip": device_ip,
            "domain": domain,
            "source": source,
            "period_start": get_period_start(seen_at),
            "first_seen": seen_at,
            "last_seen": seen_at,
            "hit_count": hits,
        }

    def read_rows(self, export):
        text = export["buffer"].getvalue().decode("utf-8-sig")
        return list(csv.reader(StringIO(text)))

    # Sonuç, testi çalıştıran bilgisayarın kendi IP adresine bağlı olmasın.
    @mock.patch(
        "domain_manager.get_this_computer",
        return_value={"addresses": frozenset(), "hostname": None},
    )
    def test_one_row_per_device_and_domain_within_the_range(self, _this_computer):
        now = datetime.now()
        recent = now.strftime("%Y-%m-%d %H:%M:%S")
        earlier = (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
        old = (now - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S")

        save_device_hostnames(
            [
                {
                    "ip_address": "192.168.1.5",
                    "mac_address": "02:00:00:00:00:05",
                    "seen_at": recent,
                    "hostname": "=cmd|' /C calc'!A0",
                    "hostname_source": "DHCP",
                }
            ]
        )
        save_domain_visits(
            [
                self.visit("192.168.1.5", "www.example.com", "DNS", earlier, 3),
                self.visit("192.168.1.5", "www.example.com", "TLS", recent, 2),
                self.visit("192.168.1.6", "example.org", "HTTP", recent, 1),
                self.visit("192.168.1.6", "old.example.net", "DNS", old, 9),
            ]
        )

        export = create_domain_csv(minutes=1440)
        rows = self.read_rows(export)

        self.assertEqual(
            rows[0],
            [
                "Device",
                "Device IP",
                "Domain",
                "Sources",
                "Hits",
                "First Seen",
                "Last Seen",
            ],
        )
        self.assertEqual(export["record_count"], 2)
        self.assertTrue(export["filename"].startswith("netwatch_domains_"))

        by_domain = {row[2]: row for row in rows[1:]}

        # Aynı cihaz ve alan adının saatlik satırları birleşir.
        self.assertEqual(by_domain["www.example.com"][1], "192.168.1.5")
        self.assertEqual(by_domain["www.example.com"][3], "DNS TLS")
        self.assertEqual(by_domain["www.example.com"][4], "5")
        self.assertEqual(by_domain["www.example.com"][5], earlier)
        self.assertEqual(by_domain["www.example.com"][6], recent)

        # Ağdan gelen cihaz adı formül olarak çalışmaz.
        self.assertEqual(by_domain["www.example.com"][0], "'=cmd|' /C calc'!A0")

        # Aralık dışındaki ziyaret yazılmaz; 7 günde görünür.
        self.assertNotIn("old.example.net", by_domain)
        self.assertEqual(create_domain_csv(minutes=10080)["record_count"], 3)

    def test_invalid_range_falls_back_to_24_hours(self):
        self.assertEqual(create_domain_csv(minutes="abc")["minutes"], 1440)
        self.assertEqual(create_domain_csv(minutes=999)["minutes"], 1440)


if __name__ == "__main__":
    unittest.main()
