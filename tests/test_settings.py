import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import database
import settings_manager
from detector import ThreatDetector, threat_detector


class TemporaryDatabaseMixin:
    def use_temporary_database(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.original_data_dir = database.DATA_DIR
        self.original_database_path = database.DATABASE_PATH

        database.DATA_DIR = Path(self.temporary_directory.name)
        database.DATABASE_PATH = database.DATA_DIR / "test.db"
        database.init_database()

    def restore_database(self):
        database.DATA_DIR = self.original_data_dir
        database.DATABASE_PATH = self.original_database_path
        self.temporary_directory.cleanup()


class SettingsManagerTests(TemporaryDatabaseMixin, unittest.TestCase):
    def setUp(self):
        self.use_temporary_database()
        self.detector = ThreatDetector()

    def tearDown(self):
        self.restore_database()

    def test_saved_values_are_applied_and_survive_restart(self):
        result = settings_manager.save_settings(
            {"PORT_SCAN_PORT_LIMIT": "25", "RETENTION_DAYS": 7},
            detector=self.detector,
        )

        self.assertTrue(result["saved"])
        self.assertEqual(self.detector.PORT_SCAN_PORT_LIMIT, 25)
        self.assertEqual(settings_manager.get_retention_days(), 7)

        restarted_detector = ThreatDetector()
        settings_manager.apply_saved_detector_settings(restarted_detector)

        self.assertEqual(restarted_detector.PORT_SCAN_PORT_LIMIT, 25)

        fields = settings_manager.get_settings_data(restarted_detector)["detector"]
        port_limit = next(f for f in fields if f["name"] == "PORT_SCAN_PORT_LIMIT")

        self.assertEqual(port_limit["source"], "saved")
        self.assertEqual(port_limit["default"], ThreatDetector.PORT_SCAN_PORT_LIMIT)

    def test_invalid_values_save_nothing(self):
        result = settings_manager.save_settings(
            {
                "PORT_SCAN_PORT_LIMIT": "30",
                "SYN_FLOOD_WINDOW": 0,
                "DNS_PACKET_LIMIT": "many",
                "ALERT_COOLDOWN": True,
                "NOT_A_SETTING": 5,
            },
            detector=self.detector,
        )

        self.assertFalse(result["saved"])
        self.assertEqual(
            set(result["errors"]),
            {"SYN_FLOOD_WINDOW", "DNS_PACKET_LIMIT", "ALERT_COOLDOWN", "NOT_A_SETTING"},
        )
        self.assertEqual(
            self.detector.PORT_SCAN_PORT_LIMIT, ThreatDetector.PORT_SCAN_PORT_LIMIT
        )
        self.assertEqual(settings_manager.read_saved_settings(), {})

    def test_non_object_body_is_rejected(self):
        self.assertFalse(settings_manager.save_settings(["x"], self.detector)["saved"])
        self.assertFalse(settings_manager.save_settings(None, self.detector)["saved"])

    def test_reset_returns_to_environment_then_default(self):
        settings_manager.save_settings(
            {"ICMP_FLOOD_PACKET_LIMIT": 500}, detector=self.detector
        )

        with patch.dict("os.environ", {"NETWATCH_ICMP_FLOOD_PACKET_LIMIT": "80"}):
            settings_manager.reset_settings(detector=self.detector)

            self.assertEqual(self.detector.ICMP_FLOOD_PACKET_LIMIT, 80)
            self.assertEqual(settings_manager.read_saved_settings(), {})

        settings_manager.reset_settings(detector=self.detector)

        self.assertEqual(
            self.detector.ICMP_FLOOD_PACKET_LIMIT,
            ThreatDetector.ICMP_FLOOD_PACKET_LIMIT,
        )

    def test_retention_uses_environment_when_nothing_is_saved(self):
        with patch.dict("os.environ", {"NETWATCH_RETENTION_DAYS": "0"}):
            self.assertEqual(settings_manager.get_retention_days(), 0)

        with patch.dict("os.environ", {"NETWATCH_RETENTION_DAYS": "9999"}):
            self.assertEqual(settings_manager.get_retention_days(), 365)

        with patch.dict("os.environ", {"NETWATCH_RETENTION_DAYS": "abc"}):
            self.assertEqual(settings_manager.get_retention_days(), 30)


class DatabaseCompactionTests(TemporaryDatabaseMixin, unittest.TestCase):
    def setUp(self):
        self.use_temporary_database()

    def tearDown(self):
        self.restore_database()

    def test_compacting_after_cleanup_shrinks_the_file(self):
        with database.get_connection() as connection:
            connection.executemany(
                """
                INSERT INTO packets (
                    captured_at, source_ip, destination_ip, protocol, packet_length
                )
                VALUES ('2000-01-01 00:00:00', '10.0.0.1', '10.0.0.2', 'TCP', ?)
                """,
                [(index,) for index in range(20000)],
            )

        database.cleanup_old_records(days=1)

        size_before, size_after = database.compact_database()

        self.assertGreater(size_before, 0)
        self.assertLess(size_after, size_before)
        self.assertEqual(database.get_database_size(), size_after)


class SettingsApiTests(TemporaryDatabaseMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Uygulama yüklenirken veritabanını açtığı için geçici
        # veritabanı içe aktarmadan önce hazırlanır.
        cls.use_temporary_database(cls)

        from app import app

        app.config["TESTING"] = True
        cls.client = app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.restore_database(cls)

    def tearDown(self):
        threat_detector.reset_settings()

    def test_settings_page_and_api(self):
        page = self.client.get("/settings")
        data = self.client.get("/api/settings").get_json()

        self.assertEqual(page.status_code, 200)
        self.assertIn("Detection Thresholds", page.get_data(as_text=True))
        self.assertIn(
            "UDP_SCAN_PORT_LIMIT", [field["name"] for field in data["detector"]]
        )
        self.assertEqual(data["retention"]["name"], "RETENTION_DAYS")

    def test_saving_through_api_updates_running_detector(self):
        response = self.client.post(
            "/api/settings", json={"SYN_FLOOD_PACKET_LIMIT": 250}
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(threat_detector.SYN_FLOOD_PACKET_LIMIT, 250)

        reset_response = self.client.post("/api/settings/reset", json={})

        self.assertEqual(reset_response.status_code, 200)
        self.assertEqual(
            threat_detector.SYN_FLOOD_PACKET_LIMIT,
            ThreatDetector.SYN_FLOOD_PACKET_LIMIT,
        )

    def test_invalid_values_return_field_errors(self):
        response = self.client.post("/api/settings", json={"PORT_SCAN_WINDOW": -1})

        self.assertEqual(response.status_code, 400)
        self.assertIn("PORT_SCAN_WINDOW", response.get_json()["errors"])

    def test_settings_reject_cross_site_requests(self):
        form_response = self.client.post(
            "/api/settings",
            data="PORT_SCAN_WINDOW=1",
            content_type="application/x-www-form-urlencoded",
        )

        foreign_origin_response = self.client.post(
            "/api/settings/reset",
            json={},
            headers={"Origin": "http://evil.example"},
        )

        self.assertEqual(form_response.status_code, 415)
        self.assertEqual(foreign_origin_response.status_code, 403)

    def test_export_information_includes_database_size(self):
        data = self.client.get("/api/exports/info").get_json()

        self.assertGreater(data["database_size"], 0)


if __name__ == "__main__":
    unittest.main()
