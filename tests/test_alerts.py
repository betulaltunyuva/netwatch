import importlib.util
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import database
from alert_manager import acknowledge_alerts, get_alerts_data, get_new_alert_count


def time_text(minutes_ago):
    moment = datetime.now() - timedelta(minutes=minutes_ago)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def make_alert(alert_type, severity, source_ip, minutes_ago, message=None):
    return {
        "alert_type": alert_type,
        "severity": severity,
        "message": message or f"{alert_type} from {source_ip}",
        "source_ip": source_ip,
        "created_at": time_text(minutes_ago),
    }


class AlertManagerTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.original_data_dir = database.DATA_DIR
        self.original_database_path = database.DATABASE_PATH

        database.DATA_DIR = Path(self.temporary_directory.name)
        database.DATABASE_PATH = database.DATA_DIR / "test.db"
        database.init_database()

        database.save_alerts(
            [
                make_alert("PORT_SCAN", "HIGH", "192.168.1.35", 5),
                make_alert("SYN_FLOOD", "CRITICAL", "192.168.1.36", 30),
                make_alert("ICMP_FLOOD", "MEDIUM", "192.168.1.37", 120),
                make_alert("PORT_SCAN", "HIGH", "192.168.1.35", 60 * 48),
            ]
        )

    def tearDown(self):
        database.DATA_DIR = self.original_data_dir
        database.DATABASE_PATH = self.original_database_path
        self.temporary_directory.cleanup()

    def test_summary_counts_alerts_in_selected_range(self):
        data = get_alerts_data(minutes=1440)

        self.assertEqual(data["summary"]["total_alerts"], 3)
        self.assertEqual(data["summary"]["new_alerts"], 3)
        self.assertEqual(data["summary"]["high_alerts"], 2)
        self.assertEqual(data["summary"]["sources"], 3)
        self.assertEqual(data["matching_count"], 3)

        self.assertEqual(
            data["alert_types"],
            ["ICMP_FLOOD", "PORT_SCAN", "SYN_FLOOD"],
        )

    def test_filters_are_applied(self):
        self.assertEqual(
            len(get_alerts_data(minutes=60)["alerts"]),
            2,
        )

        severity = get_alerts_data(minutes=1440, severity="critical")
        self.assertEqual(
            [alert["alert_type"] for alert in severity["alerts"]],
            ["SYN_FLOOD"],
        )

        alert_type = get_alerts_data(minutes=43200, alert_type="port_scan")
        self.assertEqual(alert_type["matching_count"], 2)

        search = get_alerts_data(minutes=1440, search="1.37")
        self.assertEqual(search["matching_count"], 1)

    def test_invalid_filters_fall_back_to_defaults(self):
        data = get_alerts_data(
            minutes="abc",
            severity="URGENT",
            status="unknown",
            limit=99999,
        )

        self.assertEqual(
            data["filters"],
            {
                "minutes": 1440,
                "severity": "",
                "alert_type": "",
                "status": "all",
                "search": "",
                "limit": 500,
            },
        )

    def test_like_wildcards_in_search_are_literal(self):
        self.assertEqual(get_alerts_data(search="%")["matching_count"], 0)
        # "_" joker olsaydı "1.35" ile eşleşirdi.
        self.assertEqual(get_alerts_data(search="1_35")["matching_count"], 0)

    def test_selected_alerts_are_marked_as_seen(self):
        alerts = get_alerts_data(minutes=1440)["alerts"]
        first_id = alerts[0]["id"]

        self.assertEqual(
            acknowledge_alerts([first_id, str(first_id), "x", True, -1]),
            1,
        )

        # Aynı uyarı ikinci kez sayılmaz.
        self.assertEqual(acknowledge_alerts([first_id]), 0)

        seen = get_alerts_data(minutes=1440, status="seen")["alerts"]
        new = get_alerts_data(minutes=1440, status="new")["alerts"]

        self.assertEqual([alert["id"] for alert in seen], [first_id])
        self.assertTrue(seen[0]["acknowledged"])
        self.assertEqual(len(new), 2)
        self.assertEqual(get_new_alert_count(), 3)

    def test_all_alerts_are_marked_as_seen(self):
        self.assertEqual(acknowledge_alerts(acknowledge_all=True), 4)
        self.assertEqual(get_new_alert_count(), 0)
        self.assertEqual(acknowledge_alerts(), 0)


class AlertMigrationTests(unittest.TestCase):
    def test_old_database_gets_acknowledged_column(self):
        with tempfile.TemporaryDirectory() as directory:
            original_data_dir = database.DATA_DIR
            original_database_path = database.DATABASE_PATH

            database.DATA_DIR = Path(directory)
            database.DATABASE_PATH = database.DATA_DIR / "old.db"

            try:
                connection = sqlite3.connect(database.DATABASE_PATH)
                connection.execute(
                    """
                    CREATE TABLE alerts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        alert_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        message TEXT NOT NULL,
                        source_ip TEXT,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                connection.execute(
                    "INSERT INTO alerts (alert_type, severity, message, "
                    "source_ip, created_at) VALUES ('PORT_SCAN', 'HIGH', "
                    "'old alert', '192.168.1.5', datetime('now', 'localtime'))"
                )
                connection.commit()
                connection.close()

                database.init_database()

                self.assertEqual(get_new_alert_count(), 1)

            finally:
                database.DATA_DIR = original_data_dir
                database.DATABASE_PATH = original_database_path


@unittest.skipUnless(
    importlib.util.find_spec("flask_socketio") is not None,
    "Flask dependencies are not installed.",
)
class AlertApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary_directory = tempfile.TemporaryDirectory()
        cls.original_data_dir = database.DATA_DIR
        cls.original_database_path = database.DATABASE_PATH

        database.DATA_DIR = Path(cls.temporary_directory.name)
        database.DATABASE_PATH = database.DATA_DIR / "test.db"
        database.init_database()

        from app import app

        app.config["TESTING"] = True
        cls.client = app.test_client()

    @classmethod
    def tearDownClass(cls):
        database.DATA_DIR = cls.original_data_dir
        database.DATABASE_PATH = cls.original_database_path
        cls.temporary_directory.cleanup()

    def test_alerts_can_be_acknowledged_through_api(self):
        database.save_alerts([make_alert("PORT_SCAN", "HIGH", "192.168.1.35", 1)])

        alert_id = self.client.get("/api/alerts").get_json()["alerts"][0]["id"]

        response = self.client.post(
            "/api/alerts/acknowledge",
            json={"ids": [alert_id]},
        )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["acknowledged"], 1)

        page = self.client.get("/alerts").get_data(as_text=True)
        self.assertNotIn('class="navigation-count"', page)

    def test_acknowledge_rejects_cross_site_requests(self):
        form_response = self.client.post(
            "/api/alerts/acknowledge",
            data="all=true",
            content_type="application/x-www-form-urlencoded",
        )

        foreign_origin_response = self.client.post(
            "/api/alerts/acknowledge",
            json={"all": True},
            headers={"Origin": "http://evil.example"},
        )

        self.assertEqual(form_response.status_code, 415)
        self.assertEqual(foreign_origin_response.status_code, 403)


if __name__ == "__main__":
    unittest.main()
