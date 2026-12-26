import unittest
from datetime import datetime, timedelta

import database
from alert_manager import get_new_alert_count
from notifier import AlertNotifier
from snooze_manager import (
    MAX_ACTIVE_SNOOZES,
    SnoozeError,
    create_snooze,
    end_snooze,
    get_active_snoozes,
    split_snoozed,
)
from tests.support import use_temporary_database
from tests.test_notifier import save_alert

NOW = datetime(2026, 12, 26, 10, 0, 0)


def alert(alert_id, alert_type="HIGH_TRAFFIC", source_ip="192.168.1.40"):
    return {"id": alert_id, "alert_type": alert_type, "source_ip": source_ip}


class SnoozeTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_invalid_requests_are_refused(self):
        cases = [
            {},
            {"source_ip": "not-an-ip"},
            {"alert_type": "bad type; DROP"},
            {"source_ip": "192.168.1.40", "minutes": 5},
            {"source_ip": "192.168.1.40", "minutes": True},
            {"source_ip": "192.168.1.40", "minutes": "soon"},
        ]

        for options in cases:
            with self.subTest(options=options), self.assertRaises(SnoozeError):
                create_snooze(**{"minutes": 60, **options})

        self.assertEqual(get_active_snoozes(), [])

    def test_snooze_ends_by_itself(self):
        snooze = create_snooze("192.168.1.40", "high_traffic", 60, now=NOW)

        self.assertEqual(snooze["alert_type"], "HIGH_TRAFFIC")
        self.assertEqual(snooze["until"], "2026-12-26 11:00:00")
        self.assertEqual(len(get_active_snoozes(NOW + timedelta(minutes=59))), 1)
        self.assertEqual(get_active_snoozes(NOW + timedelta(minutes=60)), [])

    def test_same_scope_is_replaced_and_can_be_ended(self):
        create_snooze("192.168.1.40", None, 60, now=NOW)
        create_snooze("192.168.1.40", None, 1440, now=NOW)
        create_snooze("192.168.1.40", "HIGH_TRAFFIC", 60, now=NOW)

        snoozes = get_active_snoozes(NOW)

        self.assertEqual(len(snoozes), 2)
        self.assertEqual(snoozes[-1]["until"], "2026-12-27 10:00:00")

        self.assertTrue(end_snooze(snoozes[0]["id"]))
        self.assertFalse(end_snooze(snoozes[0]["id"]))
        self.assertFalse(end_snooze("x"))
        self.assertFalse(end_snooze(True))
        self.assertEqual(len(get_active_snoozes(NOW)), 1)

    def test_number_of_snoozes_is_limited(self):
        for number in range(MAX_ACTIVE_SNOOZES):
            create_snooze(f"10.0.{number // 250}.{number % 250 + 1}", None, 60, now=NOW)

        with self.assertRaises(SnoozeError):
            create_snooze("192.168.1.40", None, 60, now=NOW)

    def test_snoozing_marks_matching_alerts_as_seen(self):
        save_alert(alert_type="HIGH_TRAFFIC", source_ip="192.168.1.40")
        save_alert(alert_type="PORT_SCAN", source_ip="192.168.1.40")
        save_alert(alert_type="HIGH_TRAFFIC", source_ip="192.168.1.41")

        snooze = create_snooze("192.168.1.40", "HIGH_TRAFFIC", 60)

        self.assertEqual(snooze["acknowledged"], 1)
        self.assertEqual(get_new_alert_count(), 2)

        self.assertEqual(create_snooze(None, "HIGH_TRAFFIC", 60)["acknowledged"], 1)
        self.assertEqual(get_new_alert_count(), 1)

    def test_scopes_match_the_right_alerts(self):
        create_snooze("192.168.1.40", None, 60, now=NOW)
        create_snooze(None, "NEW_DEVICE", 60, now=NOW)

        shown, snoozed = split_snoozed(
            [
                alert(1),
                alert(2, "PORT_SCAN"),
                alert(3, source_ip="192.168.1.41"),
                alert(4, "NEW_DEVICE", "192.168.1.99"),
                alert(5, "ARP_SPOOFING", None),
            ],
            now=NOW,
        )

        self.assertEqual([item["id"] for item in shown], [3, 5])
        self.assertEqual([item["id"] for item in snoozed], [1, 2, 4])
        self.assertEqual(split_snoozed([]), ([], []))


class NotifierSnoozeTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        self.notifier = AlertNotifier(minimum_severity="LOW")
        self.notifier.check()

    def test_snoozed_alerts_are_not_reported_but_kept(self):
        create_snooze("192.168.1.50", None, 60)

        save_alert(severity="CRITICAL", source_ip="192.168.1.50")
        save_alert(severity="MEDIUM", source_ip="192.168.1.50")
        save_alert(severity="CRITICAL", source_ip="192.168.1.51")

        with self.assertLogs("netwatch.notifier", "INFO"):
            reported = self.notifier.check()

        self.assertEqual([item["source_ip"] for item in reported], ["192.168.1.51"])
        # Kaydedilir ama menüdeki sayaç artmaz.
        self.assertEqual(database.get_alert_count(), 3)
        self.assertEqual(get_new_alert_count(), 1)

    def test_snoozes_that_ended_no_longer_apply(self):
        snooze = create_snooze("192.168.1.50", None, 60)
        end_snooze(snooze["id"])

        save_alert(source_ip="192.168.1.50")

        self.assertEqual(len(self.notifier.check()), 1)

    def test_lower_severities_are_still_left_out(self):
        notifier = AlertNotifier(minimum_severity="HIGH")
        notifier.check()

        save_alert(severity="MEDIUM")
        save_alert(severity="HIGH")

        self.assertEqual([item["severity"] for item in notifier.check()], ["HIGH"])


class SnoozeApiTests(unittest.TestCase):
    def setUp(self):
        from tests.support import create_test_app

        self.client = create_test_app(self).test_client()

    def test_snooze_list_create_and_end(self):
        save_alert(alert_type="HIGH_TRAFFIC", source_ip="192.168.1.40")

        response = self.client.post(
            "/api/alerts/snoozes",
            json={
                "source_ip": "192.168.1.40",
                "alert_type": "HIGH_TRAFFIC",
                "minutes": 480,
            },
        )

        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.get_json()["new_alerts"], 0)

        data = self.client.get("/api/alerts/snoozes").get_json()

        self.assertEqual(data["minutes"], [60, 480, 1440, 10080])
        self.assertEqual(len(data["snoozes"]), 1)

        snooze_id = data["snoozes"][0]["id"]

        self.assertEqual(
            self.client.post(
                "/api/alerts/snoozes/end", json={"id": snooze_id}
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.post(
                "/api/alerts/snoozes/end", json={"id": snooze_id}
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.get("/api/alerts/snoozes").get_json()["snoozes"], []
        )

    def test_invalid_snooze_is_explained(self):
        for body in ({"minutes": 60}, {"source_ip": "x", "minutes": 60}, [1, 2]):
            with self.subTest(body=body):
                response = self.client.post("/api/alerts/snoozes", json=body)

                self.assertEqual(response.status_code, 400)
                self.assertIn("error", response.get_json())

    def test_only_from_the_netwatch_page(self):
        body = {"source_ip": "192.168.1.40", "minutes": 60}

        self.assertEqual(
            self.client.post(
                "/api/alerts/snoozes",
                json=body,
                headers={"Origin": "https://evil.example"},
            ).status_code,
            403,
        )
        self.assertEqual(
            self.client.post("/api/alerts/snoozes", data="source_ip=1").status_code, 415
        )
        self.assertEqual(
            self.client.get("/api/alerts/snoozes").get_json()["snoozes"], []
        )


if __name__ == "__main__":
    unittest.main()
