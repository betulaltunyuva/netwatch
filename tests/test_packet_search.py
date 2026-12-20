import unittest
from pathlib import Path

import database
from export_manager import create_pcap_export
from packet_search import (
    build_packet_filters,
    normalize_datetime,
    normalize_limit,
    normalize_port,
    normalize_protocol,
    search_packets,
)
from tests.support import use_temporary_database

PROJECT_DIR = Path(__file__).resolve().parent.parent


def packet(captured_at, source_ip, destination_ip, protocol, source_port, port):
    return {
        "captured_at": captured_at,
        "source_ip": source_ip,
        "destination_ip": destination_ip,
        "protocol": protocol,
        "source_port": source_port,
        "destination_port": port,
        "packet_length": 60,
    }


class SearchValueTests(unittest.TestCase):
    def test_port_must_be_a_valid_port_number(self):
        self.assertEqual(normalize_port("443"), 443)
        self.assertEqual(normalize_port(65535), 65535)

        for value in (None, "", "0", "65536", "-1", "http", "1.5"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_port(value))

    def test_unknown_protocol_is_ignored(self):
        self.assertEqual(normalize_protocol(" tcp "), "TCP")
        self.assertEqual(normalize_protocol("SCTP"), "")
        self.assertEqual(normalize_protocol(None), "")

    def test_limit_stays_between_10_and_500(self):
        self.assertEqual(normalize_limit("50"), 50)
        self.assertEqual(normalize_limit(1), 10)
        self.assertEqual(normalize_limit(10_000), 500)
        self.assertEqual(normalize_limit("all"), 100)

    def test_datetime_from_the_browser_covers_the_whole_minute(self):
        self.assertEqual(normalize_datetime("2026-07-14T16:30"), "2026-07-14 16:30:00")
        self.assertEqual(
            normalize_datetime("2026-07-14T16:30", is_end=True),
            "2026-07-14 16:30:59",
        )
        self.assertEqual(
            normalize_datetime("2026-07-14 16:30:15", is_end=True),
            "2026-07-14 16:30:15",
        )

        for value in (None, "", "yesterday", "2026-13-01T10:00", "2026-07-14"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_datetime(value))

    def test_filter_values_are_sent_as_parameters(self):
        where_sql, parameters, filters = build_packet_filters(
            source_ip="1' OR '1'='1", port="53"
        )

        self.assertNotIn("OR '1'='1", where_sql)
        self.assertIn("%1' OR '1'='1%", parameters)
        self.assertEqual(parameters[-2:], [53, 53])
        self.assertEqual(filters["port"], 53)

    def test_no_filters_means_no_where_clause(self):
        where_sql, parameters, _ = build_packet_filters()

        self.assertEqual(where_sql, "")
        self.assertEqual(parameters, [])


class SearchTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

        database.save_packets(
            [
                packet("2026-07-14 16:29:59", "192.168.1.10", "8.8.8.8", "UDP", 50000, 53),
                packet("2026-07-14 16:30:00", "192.168.1.10", "1.1.1.1", "TCP", 50001, 443),
                packet("2026-07-14 16:30:59", "192.168.1.20", "192.168.1.10", "TCP", 443, 50002),
                packet("2026-07-14 16:31:00", "192.168.1.20", "9.9.9.9", "ICMP", None, None),
            ]
        )  # fmt: skip

    def test_port_matches_source_or_destination(self):
        result = search_packets(port=443)

        self.assertEqual(result["summary"]["total_packets"], 2)
        self.assertEqual(result["summary"]["tcp_packets"], 2)

    def test_time_range_includes_both_ends(self):
        result = search_packets(
            start_time="2026-07-14T16:30", end_time="2026-07-14T16:30"
        )

        self.assertEqual(
            [row["captured_at"] for row in result["packets"]],
            ["2026-07-14 16:30:59", "2026-07-14 16:30:00"],
        )

    def test_filters_are_combined(self):
        result = search_packets(source_ip="192.168.1.20", protocol="icmp")

        self.assertEqual(result["summary"]["total_packets"], 1)
        self.assertEqual(result["packets"][0]["destination_ip"], "9.9.9.9")
        self.assertEqual(result["filters"]["protocol"], "ICMP")

    def test_invalid_filters_are_ignored(self):
        result = search_packets(protocol="SCTP", port="http", start_time="soon")

        self.assertEqual(result["summary"]["total_packets"], 4)


class PcapExportTests(unittest.TestCase):
    def test_pcap_file_is_built_in_memory_without_files_in_the_project(self):
        from scapy.layers.inet import IP, UDP
        from scapy.layers.l2 import Ether

        packets = [
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src="192.168.1.10", dst="192.168.1.20")
            / UDP(sport=50000, dport=53)
        ] * 3

        project_files = set(PROJECT_DIR.iterdir())

        result = create_pcap_export(packets)

        self.assertIsNotNone(result)
        pcap_bytes = result["buffer"].getvalue()

        # Klasik PCAP dosyasının başlangıç baytları (little endian).
        self.assertEqual(pcap_bytes[:4], bytes.fromhex("d4c3b2a1"))
        self.assertEqual(result["record_count"], 3)
        self.assertTrue(result["filename"].endswith(".pcap"))
        self.assertEqual(set(PROJECT_DIR.iterdir()), project_files)

    def test_no_packets_means_no_file(self):
        self.assertIsNone(create_pcap_export([]))


if __name__ == "__main__":
    unittest.main()
