"""
NetWatch performans ölçümü.

Üç şeyi ölçer ve Markdown tablosu yazdırır:

1. Paket işleme hızı: canlı yakalamadaki NetworkMonitor.process_packet
   (ayrıştırma, tespit kuralları, alan adı çıkarma) saniyede kaç paket?
2. Veritabanına yazma hızı: toplu kayıt saniyede kaç paket?
3. Sayfa sorguları: büyük bir veritabanında sayfaların verisi kaç ms?

Geçici bir klasör kullanılır; gerçek veritabanına dokunulmaz ve
ağa paket gönderilmez.

Kullanım:
    python -m evaluation.benchmark
    python -m evaluation.benchmark --rows 1000000
"""

import argparse
import platform
import random
import statistics
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import database
from alert_manager import get_alerts_data
from device_manager import get_devices_data, register_device
from domain_manager import get_domains_data
from evaluation.evaluate import SEED, make_detector
from evaluation.scenarios import SCENARIOS
from export_manager import get_export_information
from packet_search import search_packets
from sniffer import NetworkMonitor

# Paket işleme ölçümü için senaryolardan karışık trafik.
PIPELINE_SCENARIOS = ("web-browsing", "quic-video", "windows-startup", "speed-test")

LOCAL_DEVICES = [f"192.168.1.{host}" for host in range(2, 40)]
SERVERS = [f"203.0.113.{host}" for host in range(1, 200)]


def measure_pipeline(rounds: int) -> tuple[int, list[float]]:
    """
    Senaryo paketlerini rounds kez, her seferinde yeni bir monitörle
    işler. (tur başına paket sayısı, turların saniyede paket hızları)
    döndürür. Dizüstü bilgisayarda hız güç ve ısı durumuna göre çok
    değiştiği için tek bir ölçüm yerine ortanca ve aralık verilir.
    """

    packets: list[Any] = []

    for scenario in SCENARIOS:
        if scenario.key in PIPELINE_SCENARIOS:
            packets.extend(scenario.build(random.Random(SEED)))

    rates = []

    for _ in range(rounds):
        monitor = NetworkMonitor(detector=make_detector())

        start = time.perf_counter()

        for packet in packets:
            monitor.process_packet(packet)

            # Veritabanı ölçümü ayrı yapılır; bekleyen kayıtlar birikmesin.
            if len(monitor.pending_packets) >= 1000:
                monitor.pending_packets.clear()

        rates.append(len(packets) / (time.perf_counter() - start))

    return len(packets), rates


def fake_packets(count: int, rng: random.Random) -> list[dict[str, Any]]:
    """Son 30 güne yayılmış, gerçekçi dağılımlı paket kayıtları."""

    now = datetime.now()
    rows = []

    for index in range(count):
        moment = now - timedelta(seconds=rng.uniform(0, 30 * 86400))
        device = rng.choice(LOCAL_DEVICES)
        server = rng.choice(SERVERS)
        outgoing = index % 2 == 0
        protocol = rng.choices(["TCP", "UDP", "ICMP"], weights=[80, 18, 2])[0]
        port = None if protocol == "ICMP" else rng.choice([443, 80, 53, 123, 5228])

        rows.append(
            {
                "captured_at": moment.strftime("%Y-%m-%d %H:%M:%S"),
                "source_ip": device if outgoing else server,
                "destination_ip": server if outgoing else device,
                "protocol": protocol,
                "source_port": None if port is None else 40000 + index % 20000,
                "destination_port": port,
                "packet_length": rng.randint(60, 1500),
            }
        )

    # Canlı yakalamada paketler zaman sırasıyla yazılır.
    rows.sort(key=lambda row: str(row["captured_at"]))

    return rows


def measure_inserts(rows: list[dict[str, Any]], batch_size: int) -> float:
    """Kayıtları canlı yakalamadaki gruplarla yazar; saniye."""

    start = time.perf_counter()

    for index in range(0, len(rows), batch_size):
        database.save_packets(rows[index : index + batch_size])

    return time.perf_counter() - start


def median_ms(function: Callable[[], Any], runs: int = 5) -> float:
    """Sorgunun birkaç çalıştırmadaki ortanca süresi (ms)."""

    times = []

    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append((time.perf_counter() - start) * 1000)

    return statistics.median(times)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument(
        "--rows",
        type=int,
        default=1_000_000,
        help="packets stored in the test database (default 1,000,000)",
    )
    parser.add_argument(
        "--rounds",
        type=int,
        default=7,
        help="how many times packet processing is measured (default 7)",
    )
    args = parser.parse_args(argv)

    rng = random.Random(SEED)

    pipeline_count, pipeline_rates = measure_pipeline(args.rounds)

    with tempfile.TemporaryDirectory(prefix="netwatch-benchmark-") as folder:
        database.configure_database(Path(folder) / "benchmark.db")
        database.init_database()

        now_text = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        for device in LOCAL_DEVICES:
            register_device(device, None, now_text)

        print(f"Writing {args.rows:,} packets ...", file=sys.stderr)

        rows = fake_packets(args.rows, rng)
        insert_seconds = measure_inserts(rows, NetworkMonitor.DATABASE_BATCH_SIZE)
        del rows

        size_mb = database.get_database_size() / (1024 * 1024)

        queries = {
            "Traffic History (last hour)": lambda: database.get_history_data(60),
            "Traffic History (last 30 days)": lambda: database.get_history_data(43200),
            "Packet Search (one device, 30 days)": lambda: search_packets(
                source_ip=LOCAL_DEVICES[0]
            ),
            "Packet Search (port 53, 30 days)": lambda: search_packets(port=53),
            "Network Devices": lambda: get_devices_data(60),
            "Alerts (24 hours)": lambda: get_alerts_data(),
            "Domains (24 hours)": lambda: get_domains_data(),
            "Data Export counts": get_export_information,
        }

        query_times = {name: median_ms(query) for name, query in queries.items()}

        database.configure_database(None)

    print(f"## Performance ({datetime.now():%Y-%m-%d})\n")
    print(
        f"Measured with `python -m evaluation.benchmark --rows {args.rows}` on "
        f"{platform.system()} {platform.release()}, Python "
        f"{platform.python_version()}, {platform.processor() or platform.machine()}.\n"
    )
    print("| Measurement | Result |")
    print("|---|---|")
    print(
        f"| Packet processing (parse, detection rules, domain names) | "
        f"**{statistics.median(pipeline_rates):,.0f} packets/s** median, "
        f"{min(pipeline_rates):,.0f} to {max(pipeline_rates):,.0f} in "
        f"{len(pipeline_rates)} runs of {pipeline_count:,} packets |"
    )
    print(
        f"| Database writes in batches of {NetworkMonitor.DATABASE_BATCH_SIZE:,} | "
        f"**{args.rows / insert_seconds:,.0f} packets/s** |"
    )
    print(f"| Database size with {args.rows:,} packets | {size_mb:,.0f} MB |")

    for name, milliseconds in query_times.items():
        print(f"| {name} | {milliseconds:,.0f} ms |")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
