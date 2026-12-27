"""
Tespit kurallarını etiketli senaryolarla ölçer.

Kullanım (proje klasöründe):

    python -m evaluation.evaluate
    python -m evaluation.evaluate --output evaluation/RESULTS.md
    python -m evaluation.evaluate --write-pcaps evaluation/pcaps
    python -m evaluation.evaluate --replay capture.pcap

Her senaryo yeni bir NetworkMonitor ve varsayılan eşiklerle
çalışan bir ThreatDetector üzerinden oynatılır. Paketler canlı
yakalamadaki gibi işlenir; veritabanına hiçbir şey yazılmaz.
"""

import argparse
import random
import sys
from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from detector import ThreatDetector, parse_trusted_devices
from evaluation.scenarios import (
    BACKGROUND,
    MIXED_SCENARIOS,
    SCENARIOS,
    START_TIME,
    Scenario,
)
from sniffer import NetworkMonitor

# Rastgele değerlerin tohumu; sonuçlar her seferinde aynıdır.
SEED = 2026

# (uyarı türü, kaynak IP, başlangıçtan saniye)
DetectedAlert = tuple[str, str | None, float]

# DetectedAlert ve uyarı mesajı.
ReplayedAlert = tuple[str, str | None, float, str]


@dataclass
class ScenarioResult:
    scenario: Scenario
    packet_count: int
    duration: float
    # (uyarı türü, kaynak, başlangıçtan saniye)
    alerts: list[DetectedAlert] = field(default_factory=list)

    def matching_alerts(self) -> list[DetectedAlert]:
        expected = self.scenario.expected_alert
        source = self.scenario.expected_source

        return [
            alert
            for alert in self.alerts
            if alert[0] == expected and (source is None or alert[1] == source)
        ]

    @property
    def detected(self) -> bool:
        return bool(self.matching_alerts())

    @property
    def time_to_detect(self) -> float | None:
        matches = self.matching_alerts()
        return round(matches[0][2] - self.scenario.attack_start, 3) if matches else None

    @property
    def unexpected_alerts(self) -> list[DetectedAlert]:
        """Saldırıda beklenmeyen, normal trafikte bütün uyarılar."""

        matches = self.matching_alerts()
        return [alert for alert in self.alerts if alert not in matches]

    @property
    def passed(self) -> bool:
        if self.scenario.kind == "attack":
            return self.detected

        return not self.alerts


def make_detector() -> ThreatDetector:
    """Ortam değişkenlerinden etkilenmeyen, varsayılan eşikli dedektör."""

    detector = ThreatDetector()

    for name in ThreatDetector.CONFIGURABLE_SETTINGS:
        setattr(detector, name, getattr(ThreatDetector, name))

    return detector


def replay_packets(
    packets: Iterable[Any],
    detector: ThreatDetector,
    start_time: float,
    strict: bool = True,
) -> tuple[list[ReplayedAlert], int]:
    """
    Paketleri canlı yakalamadaki gibi sırayla işler.

    (uyarı türü, kaynak IP, başlangıçtan saniye, mesaj)
    listesi döndürür. Veritabanına hiçbir şey yazılmaz.
    """

    monitor = NetworkMonitor(detector=detector)
    alerts: list[ReplayedAlert] = []

    for packet in packets:
        monitor.process_packet(packet)

        # process_packet hataları canlı yakalamayı durdurmamak
        # için yutar; senaryo ölçümünde ise hata sonucu bozar.
        if strict and (monitor.skipped_packets or monitor.detector_error):
            raise RuntimeError(
                "Packet could not be processed "
                f"({monitor.detector_error or 'see the log'})"
            )

        for alert in monitor.pending_alerts:
            alerts.append(
                (
                    alert["alert_type"],
                    alert["source_ip"],
                    round(float(packet.time) - start_time, 3),
                    alert["message"],
                )
            )

        monitor.pending_alerts.clear()

        # Kayıt edilen paketler bellekte birikmesin.
        monitor.pending_packets.clear()

    return alerts, monitor.skipped_packets


def run_scenario(
    scenario: Scenario, detector: ThreatDetector | None = None
) -> ScenarioResult:
    """Senaryonun paketlerini sırayla işler ve uyarıları toplar."""

    packets = scenario.build(random.Random(SEED))

    detector = detector or make_detector()
    detector.trusted_devices = parse_trusted_devices(list(scenario.trusted_ips))[0]

    try:
        alerts, _ = replay_packets(packets, detector, START_TIME)

    except RuntimeError as error:
        raise RuntimeError(f"{scenario.key}: {error}") from error

    return ScenarioResult(
        scenario=scenario,
        packet_count=len(packets),
        duration=(float(packets[-1].time) - float(packets[0].time)) if packets else 0.0,
        alerts=[alert[:3] for alert in alerts],
    )


def replay_pcap(
    path: Path, trusted_ips: Iterable[str] = ()
) -> tuple[int, list[ReplayedAlert], int]:
    """
    Bir PCAP dosyasını (ör. Wireshark kaydı) varsayılan
    eşiklerle oynatır. (paket sayısı, uyarılar, atlanan) döndürür.
    """

    from scapy.utils import PcapReader

    detector = make_detector()
    detector.trusted_devices = parse_trusted_devices(list(trusted_ips))[0]

    with PcapReader(str(path)) as reader:
        packets = list(reader)

    if not packets:
        return 0, [], 0

    alerts, skipped = replay_packets(
        packets, detector, float(packets[0].time), strict=False
    )

    return len(packets), alerts, skipped


def run_all(scenarios: Iterable[Scenario] = SCENARIOS) -> list[ScenarioResult]:
    return [run_scenario(scenario) for scenario in scenarios]


def run_mixed(
    scenarios: Iterable[Scenario] = MIXED_SCENARIOS,
) -> list[ScenarioResult]:
    """Bütün normal trafik aynı anda, saldırılar da onun içinde."""

    return [run_scenario(scenario) for scenario in scenarios]


def describe_alerts(alerts: list[DetectedAlert]) -> str:
    if not alerts:
        return "—"

    counts: dict[str, int] = {}

    for alert_type, source, _ in alerts:
        key = f"{alert_type} ({source})"
        counts[key] = counts.get(key, 0) + 1

    return ", ".join(
        f"{key} ×{count}" if count > 1 else key for key, count in counts.items()
    )


def format_time(result: ScenarioResult) -> str:
    seconds = result.time_to_detect
    return f"{seconds:.2f} s" if seconds is not None else "—"


def build_report(
    results: list[ScenarioResult], mixed: list[ScenarioResult] | None = None
) -> str:
    """Sonuçları Markdown tablosu olarak döndürür."""

    attacks = [result for result in results if result.scenario.kind == "attack"]
    benign = [result for result in results if result.scenario.kind == "benign"]

    detected = sum(result.detected for result in attacks)
    false_alarm_scenarios = sum(bool(result.alerts) for result in benign)

    mixed = mixed or []
    mixed_attacks = [result for result in mixed if result.scenario.kind == "attack"]
    mixed_background = [result for result in mixed if result.scenario.kind == "benign"]

    lines = [
        "# NetWatch Detection Evaluation",
        "",
        "Generated by `python -m evaluation.evaluate`. Each scenario is synthetic "
        "traffic built with Scapy to match how a known tool or a normal activity "
        "behaves on a home network, replayed through the same packet pipeline as "
        "live capture with the default thresholds. See "
        "[evaluation/README.md](README.md) for how the scenarios are modeled and "
        "what these numbers do and do not mean.",
        "",
        "## Summary",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| Attacks detected | **{detected} / {len(attacks)}** |",
        f"| Normal scenarios with a false alarm | **{false_alarm_scenarios} / "
        f"{len(benign)}** |",
    ]

    if mixed:
        lines += [
            f"| Attacks detected inside busy normal traffic | "
            f"**{sum(r.detected for r in mixed_attacks)} / {len(mixed_attacks)}** |",
            f"| False alarms when all normal traffic runs at once | "
            f"**{sum(len(r.alerts) for r in mixed_background)}** |",
        ]

    lines += [
        "",
        "## Attacks",
        "",
        "| Scenario | Traffic | Expected | Detected | Time to detect | Other alerts |",
        "|---|---|---|---|---|---|",
    ]

    for result in attacks:
        scenario = result.scenario
        time_text = format_time(result)
        lines.append(
            f"| {scenario.name} | {scenario.description} | "
            f"`{scenario.expected_alert}` | {'✅ Yes' if result.detected else '❌ No'} "
            f"| {time_text} | {describe_alerts(result.unexpected_alerts)} |"
        )

    lines += [
        "",
        "## Normal Traffic",
        "",
        "| Scenario | Traffic | Result | Alerts |",
        "|---|---|---|---|",
    ]

    for result in benign:
        scenario = result.scenario
        lines.append(
            f"| {scenario.name} | {scenario.description} | "
            f"{'✅ No alerts' if not result.alerts else '⚠️ False alarm'} | "
            f"{describe_alerts(result.alerts)} |"
        )

    if mixed:
        lines += build_mixed_section(results, mixed_background, mixed_attacks)

    return "\n".join(lines) + "\n"


def build_mixed_section(
    results: list[ScenarioResult],
    background: list[ScenarioResult],
    attacks: list[ScenarioResult],
) -> list[str]:
    """Hepsi aynı anda: tablo satırları."""

    alone = {result.scenario.key: result for result in results}
    packets = background[0].packet_count if background else 0
    minutes = background[0].duration / 60 if background else 0

    lines = [
        "",
        "## Everything at Once",
        "",
        f"A real network does not take turns. Here the {len(BACKGROUND)} normal "
        f"scenarios above run on one timeline ({packets:,} packets over "
        f"{minutes:.0f} minutes, the Pi-hole trusted for DNS as recommended), and "
        "each attack is replayed inside that traffic, so the same devices browse, "
        "stream, download and get attacked at the same time.",
        "",
    ]

    for result in background:
        lines.append(
            f"**{result.scenario.name}:** "
            + (
                "✅ no alerts."
                if not result.alerts
                else f"⚠️ {describe_alerts(result.alerts)}."
            )
        )

    lines += [
        "",
        "| Attack | Detected in busy traffic | Time to detect | Alone | Other alerts |",
        "|---|---|---|---|---|",
    ]

    for result in attacks:
        key = result.scenario.key.removesuffix("-in-busy-home")
        alone_result = alone.get(key)
        lines.append(
            f"| {result.scenario.name} | "
            f"{'✅ Yes' if result.detected else '❌ No'} | {format_time(result)} | "
            f"{format_time(alone_result) if alone_result else '—'} | "
            f"{describe_alerts(result.unexpected_alerts)} |"
        )

    return lines


def write_pcaps(directory: Path, keys: Collection[str] | None = None) -> None:
    """Senaryoları Wireshark ile açılabilecek PCAP dosyalarına yazar."""

    from scapy.utils import wrpcap

    directory.mkdir(parents=True, exist_ok=True)

    for scenario in SCENARIOS:
        if keys is None or scenario.key in keys:
            packets = scenario.build(random.Random(SEED))
            wrpcap(str(directory / f"{scenario.key}.pcap"), packets)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    parser.add_argument("--output", type=Path, help="write the Markdown report here")
    parser.add_argument(
        "--write-pcaps", type=Path, metavar="DIR", help="save each scenario as a PCAP"
    )
    parser.add_argument(
        "--replay",
        type=Path,
        metavar="PCAP",
        help="run a capture file through the detection rules instead",
    )
    parser.add_argument(
        "--trusted",
        nargs="*",
        default=[],
        metavar="IP",
        help="trusted devices to use with --replay",
    )
    parser.add_argument(
        "--skip-mixed",
        action="store_true",
        help="skip the slower run with all normal traffic at once",
    )
    arguments = parser.parse_args(argv)

    # Windows konsolu varsayılan olarak UTF-8 kullanmayabilir.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    if arguments.replay:
        packet_count, alerts, skipped = replay_pcap(arguments.replay, arguments.trusted)

        print(
            f"{packet_count} packets replayed, {len(alerts)} alerts, {skipped} skipped"
        )

        for alert_type, source_ip, offset, message in alerts:
            print(
                f"  {offset:9.3f} s  {alert_type:<16} {source_ip or '-':<16} {message}"
            )

        return 0

    results = run_all()
    # Hepsi aynı anda ölçümü birkaç dakika sürer.
    mixed = [] if arguments.skip_mixed else run_mixed()
    report = build_report(results, mixed)

    print(report)

    if arguments.output:
        arguments.output.write_text(report, encoding="utf-8")
        print(f"Report written to {arguments.output}")

    if arguments.write_pcaps:
        write_pcaps(arguments.write_pcaps)
        print(f"PCAP files written to {arguments.write_pcaps}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
