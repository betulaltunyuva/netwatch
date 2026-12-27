import unittest

from evaluation.evaluate import (
    build_report,
    replay_pcap,
    run_all,
    run_mixed,
    write_pcaps,
)
from evaluation.scenarios import BACKGROUND, BUSY_HOME, MIXED_SCENARIOS, SCENARIOS
from tests.support import make_temporary_directory

# Ölçümün bilinen ve README'de anlatılan zayıf noktaları.
# Bir kural değişikliği bunları düzeltirse veya yeni bir
# senaryoyu bozarsa bu test başarısız olur; böylece
# yayımlanan sonuçlar kodla birlikte güncel kalır.
KNOWN_MISSES = {
    # Varsayılan eşiği aşan gerçek DNS yükü; güvenilir
    # cihaz olarak işaretlenince alarm vermez.
    "pihole-peak",
}


class DetectionEvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = run_all()

    def test_every_scenario_has_the_expected_outcome(self):
        for result in self.results:
            with self.subTest(scenario=result.scenario.key):
                expected = result.scenario.key not in KNOWN_MISSES

                self.assertEqual(
                    result.passed,
                    expected,
                    f"alerts: {result.alerts[:5]}",
                )

    def test_attacks_raise_only_the_expected_alert(self):
        for result in self.results:
            if result.scenario.kind == "attack":
                with self.subTest(scenario=result.scenario.key):
                    self.assertEqual(result.unexpected_alerts, [])

    def test_report_matches_the_results(self):
        report = build_report(self.results)

        attacks = [r for r in self.results if r.scenario.kind == "attack"]
        detected = sum(r.detected for r in attacks)

        self.assertIn(f"**{detected} / {len(attacks)}**", report)

        for result in self.results:
            self.assertIn(result.scenario.name, report)

    def test_saved_pcaps_replay_with_the_same_alerts(self):
        directory = make_temporary_directory(self)

        write_pcaps(directory, ["arp-spoofing", "nmap-udp-scan", "bittorrent"])

        for key in ("arp-spoofing", "nmap-udp-scan", "bittorrent"):
            with self.subTest(scenario=key):
                result = next(r for r in self.results if r.scenario.key == key)

                packet_count, alerts, skipped = replay_pcap(directory / f"{key}.pcap")

                self.assertEqual(packet_count, result.packet_count)
                self.assertEqual(skipped, 0)
                self.assertEqual(
                    [alert[:2] for alert in alerts],
                    [alert[:2] for alert in result.alerts],
                )

    def test_every_scenario_key_is_unique(self):
        keys = [scenario.key for scenario in SCENARIOS]

        self.assertEqual(len(keys), len(set(keys)))


# Yoğun trafik içinde bilinen kaçırma (evaluation/README.md).
MIXED_KNOWN_MISSES = {"slow-arp-sweep-in-busy-home"}


class MixedTrafficTests(unittest.TestCase):
    """
    Hepsi aynı anda ölçümü birkaç dakika sürer; burada normal
    trafik, bir hızlı saldırı ve bilinen kaçırma denenir.
    """

    @classmethod
    def setUpClass(cls):
        keys = {"busy-home", "nmap-syn-scan-in-busy-home", *MIXED_KNOWN_MISSES}
        cls.scenarios = [s for s in MIXED_SCENARIOS if s.key in keys]
        cls.results = {r.scenario.key: r for r in run_mixed(cls.scenarios)}

    def test_all_normal_traffic_at_once_raises_no_alarm(self):
        result = self.results["busy-home"]

        self.assertGreater(result.packet_count, 15000)
        self.assertEqual(result.alerts, [])

    def test_attacks_inside_busy_traffic(self):
        for key, result in self.results.items():
            if result.scenario.kind != "attack":
                continue

            with self.subTest(scenario=key):
                self.assertEqual(result.detected, key not in MIXED_KNOWN_MISSES)
                self.assertEqual(result.unexpected_alerts, [])

    def test_every_attack_has_a_busy_version(self):
        attacks = [s for s in SCENARIOS if s.kind == "attack"]

        self.assertEqual(len(MIXED_SCENARIOS), len(attacks) + 1)
        self.assertIs(MIXED_SCENARIOS[0], BUSY_HOME)
        # Pi-hole önerilen ayarla, yalnızca DNS için güvenilir olarak girer.
        keys = {scenario.key for scenario in BACKGROUND}

        self.assertNotIn("pihole-peak", keys)
        self.assertIn("pihole-peak-trusted", keys)
        self.assertEqual(BUSY_HOME.trusted_ips, ("192.168.1.5 dns",))

    def test_report_has_the_busy_section(self):
        alone = run_all([s for s in SCENARIOS if s.key == "nmap-syn-scan"])
        report = build_report(alone, list(self.results.values()))

        self.assertIn("## Everything at Once", report)
        self.assertIn("Attacks detected inside busy normal traffic | **1 / 2**", report)
        self.assertIn(
            "False alarms when all normal traffic runs at once | **0**", report
        )


if __name__ == "__main__":
    unittest.main()
