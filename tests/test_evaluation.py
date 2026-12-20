import unittest

from evaluation.evaluate import build_report, replay_pcap, run_all, write_pcaps
from evaluation.scenarios import SCENARIOS
from tests.support import make_temporary_directory

# Ölçümün bilinen ve README'de anlatılan zayıf noktaları.
# Bir kural değişikliği bunları düzeltirse veya yeni bir
# senaryoyu bozarsa bu test başarısız olur; böylece
# yayımlanan sonuçlar kodla birlikte güncel kalır.
KNOWN_MISSES = {
    # 15 saniyede bir port: 10 saniyelik pencereye sığmaz.
    "nmap-sneaky-scan",
    # 3 saniyede bir cihaz: 15 saniyede ancak 5 cihaz eder.
    "slow-arp-sweep",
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


if __name__ == "__main__":
    unittest.main()
