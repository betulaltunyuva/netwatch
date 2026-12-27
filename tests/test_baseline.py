import sqlite3
import unittest
from unittest.mock import patch

import database
from baseline import MAX_PROFILES, TrafficBaseline
from detector import ThreatDetector
from sniffer import NetworkMonitor
from tests.support import use_temporary_database

START = 1_800_000_000.0
CAMERA = "192.168.1.45"
SERVER = "203.0.113.80"


def learn(baseline, ip_value, minutes, per_minute, replies=True):
    """Cihaza her dakika per_minute paket gönderip cevap aldırır."""

    for minute in range(minutes):
        for index in range(per_minute):
            moment = START + minute * 60 + index * (50 / per_minute)
            baseline.add_packet(ip_value, moment)

            if replies:
                baseline.add_received(ip_value, moment + 0.5)


def burst(baseline, ip_value, minute, count, received_every=None):
    """Bir dakikada count paket gönderir; ilk Anomaly'yi döndürür."""

    found = None

    for index in range(count):
        moment = START + minute * 60 + index * (50 / count)
        anomaly = baseline.add_packet(ip_value, moment)

        if received_every and index % received_every == 0:
            baseline.add_received(ip_value, moment)

        found = found or anomaly

    return found


class TrafficBaselineTests(unittest.TestCase):
    def setUp(self):
        self.baseline = TrafficBaseline(
            learning_minutes=60, multiplier=5, minimum_packets=1000
        )

    def test_learns_the_usual_amount_per_active_minute(self):
        learn(self.baseline, CAMERA, 61, 10)

        profile = self.baseline.profiles[CAMERA]

        # Son dakika henüz bitmedi; 60 dakika öğrenildi.
        self.assertEqual(profile.minutes, 60)
        self.assertAlmostEqual(profile.mean, 10)
        self.assertAlmostEqual(profile.standard_deviation, 0)

    def test_unanswered_burst_after_learning_is_reported(self):
        learn(self.baseline, CAMERA, 61, 10)

        anomaly = burst(self.baseline, CAMERA, 61, 3000)

        self.assertIsNotNone(anomaly)
        self.assertEqual(anomaly.ip_address, CAMERA)
        # Sınır: max(10 + 4 * 0, 10 * 5, 1000) = 1000 paket.
        self.assertEqual(anomaly.packets, 1000)
        # Patlama başlayınca 60. dakika da biter: 0-60 arası 61 dakika.
        self.assertEqual(anomaly.learned_minutes, 61)

    def test_nothing_is_reported_while_learning(self):
        learn(self.baseline, CAMERA, 30, 10)

        self.assertIsNone(burst(self.baseline, CAMERA, 30, 5000))

    def test_answered_traffic_is_a_download_or_upload_not_an_anomaly(self):
        learn(self.baseline, CAMERA, 61, 10)

        # Her iki gönderilen pakete bir cevap: indirme / yükleme.
        self.assertIsNone(burst(self.baseline, CAMERA, 61, 3000, received_every=2))

    def test_amount_below_any_limit_is_not_reported(self):
        learn(self.baseline, CAMERA, 61, 300)

        # 5 x 300 = 1.500 paketlik sınırın altında.
        self.assertIsNone(burst(self.baseline, CAMERA, 61, 1400))
        # 1.400 paketlik dakika da öğrenildi; sınır ~1.610'a çıktı.
        self.assertIsNotNone(burst(self.baseline, CAMERA, 62, 2000))

    def test_one_alert_per_episode_and_a_new_one_after_quiet_time(self):
        learn(self.baseline, CAMERA, 61, 10)

        self.assertIsNotNone(burst(self.baseline, CAMERA, 61, 3000))
        # Saldırı bir sonraki dakikada sürerken tekrar bildirilmez.
        self.assertIsNone(burst(self.baseline, CAMERA, 62, 3000))

        # Cihaz bir dakika sessiz kaldıktan sonra yeni saldırı.
        self.assertIsNotNone(burst(self.baseline, CAMERA, 70, 3000))

    def test_a_single_spike_does_not_ruin_the_learned_amount(self):
        learn(self.baseline, CAMERA, 61, 10)
        burst(self.baseline, CAMERA, 61, 50000)
        burst(self.baseline, CAMERA, 62, 10)

        # 50.000 paket sınırda (1.000) kırpılarak öğrenilir.
        self.assertLess(self.baseline.profiles[CAMERA].mean, 40)

    def test_replayed_packets_from_an_earlier_minute_are_counted_now(self):
        learn(self.baseline, CAMERA, 3, 10)
        profile = self.baseline.profiles[CAMERA]

        self.baseline.add_packet(CAMERA, START)

        self.assertEqual(profile.current_minute, int((START + 120) // 60))
        self.assertEqual(profile.minutes, 2)

    def test_profiles_are_limited(self):
        for index in range(MAX_PROFILES + 10):
            self.baseline.add_packet(
                f"10.0.{index // 250}.{index % 250 + 1}", START + index
            )

        self.assertEqual(len(self.baseline.profiles), MAX_PROFILES)
        # En uzun süredir görülmeyenler çıkarılır.
        self.assertNotIn("10.0.0.1", self.baseline.profiles)

    def test_profiles_can_be_saved_and_loaded(self):
        learn(self.baseline, CAMERA, 61, 10)

        rows = self.baseline.export_changed()

        self.assertEqual([row["ip_address"] for row in rows], [CAMERA])
        # Kaydedilen profil değişmeden tekrar verilmez.
        self.assertEqual(self.baseline.export_changed(), [])

        restored = TrafficBaseline()
        restored.load(rows)

        self.assertEqual(restored.profiles[CAMERA].minutes, 60)
        self.assertIsNotNone(burst(restored, CAMERA, 61, 3000))


class DetectorAnomalyTests(unittest.TestCase):
    def setUp(self):
        self.detector = ThreatDetector()

        for name in ThreatDetector.CONFIGURABLE_SETTINGS:
            setattr(self.detector, name, getattr(ThreatDetector, name))

    def send(self, source, destination, minute, count):
        alerts = []

        for index in range(count):
            moment = START + minute * 60 + index * (50 / count)
            alerts.extend(
                self.detector.analyze_packet(
                    source,
                    "UDP",
                    destination_port=8883,
                    destination_ip=destination,
                    current_time=moment,
                )
            )

        return [alert["alert_type"] for alert in alerts]

    def learn_camera(self):
        for minute in range(61):
            self.send(CAMERA, SERVER, minute, 10)
            self.send(SERVER, CAMERA, minute, 10)

    def test_unusual_traffic_alert(self):
        self.learn_camera()

        alerts = []

        for index in range(1500):
            alerts.extend(
                self.detector.analyze_packet(
                    CAMERA,
                    "UDP",
                    destination_port=80,
                    destination_ip="198.51.100.20",
                    current_time=START + 61 * 60 + index * 0.02,
                )
            )

        self.assertEqual([alert["alert_type"] for alert in alerts], ["TRAFFIC_ANOMALY"])
        self.assertEqual(alerts[0]["source_ip"], CAMERA)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")
        self.assertIn("1,000 packets were sent within a minute", alerts[0]["message"])
        self.assertIn("about 10 packets", alerts[0]["message"])

    def test_internet_and_trusted_sources_get_no_profile(self):
        self.detector.trusted_ips = {"192.168.1.5"}

        self.send(SERVER, CAMERA, 0, 5)
        self.send("192.168.1.5", SERVER, 0, 5)

        self.assertNotIn(SERVER, self.detector.baseline.profiles)
        self.assertNotIn("192.168.1.5", self.detector.baseline.profiles)

    def test_thresholds_come_from_the_settings(self):
        self.detector.ANOMALY_LEARNING_MINUTES = 10
        self.detector.ANOMALY_MIN_PACKETS = 100

        for minute in range(11):
            self.send(CAMERA, SERVER, minute, 10)

        self.assertEqual(self.send(CAMERA, SERVER, 11, 200), ["TRAFFIC_ANOMALY"])


class BaselineStorageTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_profiles_are_stored_and_updated(self):
        row = {
            "ip_address": CAMERA,
            "mean_packets": 10.0,
            "variance": 2.0,
            "learned_minutes": 60,
        }

        database.save_device_baselines([row])
        database.save_device_baselines([{**row, "learned_minutes": 61}])

        rows = database.load_device_baselines()

        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["learned_minutes"], 61)

    def test_old_profiles_are_removed_by_cleanup(self):
        database.save_device_baselines(
            [
                {
                    "ip_address": CAMERA,
                    "mean_packets": 1.0,
                    "variance": 0.0,
                    "learned_minutes": 1,
                }
            ]
        )

        with sqlite3.connect(database.get_database_path()) as connection:
            connection.execute(
                "UPDATE device_baselines SET updated_at = '2020-01-01 00:00:00'"
            )

        database.cleanup_old_records(30)

        self.assertEqual(database.load_device_baselines(), [])

    def test_live_capture_loads_and_saves_profiles(self):
        database.save_device_baselines(
            [
                {
                    "ip_address": CAMERA,
                    "mean_packets": 10.0,
                    "variance": 0.0,
                    "learned_minutes": 60,
                }
            ]
        )

        monitor = NetworkMonitor()

        # Değerlendirme ve testler start() çağırmaz; profiller
        # veritabanına yazılmaz.
        with patch("capture.records.save_device_baselines") as save:
            monitor.flush_database(force=True)

        save.assert_not_called()

        monitor.load_baselines()

        self.assertEqual(monitor.detector.baseline.profiles[CAMERA].minutes, 60)

        monitor.detector.baseline.add_packet(CAMERA, START)
        monitor.detector.baseline.add_packet(CAMERA, START + 60)
        monitor.flush_database(force=True)

        self.assertEqual(database.load_device_baselines()[0]["learned_minutes"], 61)


if __name__ == "__main__":
    unittest.main()
