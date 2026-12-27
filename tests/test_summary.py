import json
import smtplib
import unittest
import urllib.error
from datetime import datetime

import database
from config import NetWatchConfig
from notifier import AlertNotifier
from push import PushSettings
from summary import (
    collect_summary,
    format_summary,
    parse_summary_time,
    read_last_sent,
    save_last_sent,
)
from tests.support import use_temporary_database
from tests.test_notifier import SETTINGS, FakeClock

NOW = datetime(2026, 12, 26, 8, 0, 0)
NTFY = PushSettings(url="https://ntfy.sh/netwatch-summary-test", format="ntfy")


def add_alert(severity, alert_type, source_ip, created_at="2026-12-25 22:00:00"):
    database.save_alerts(
        [
            {
                "alert_type": alert_type,
                "severity": severity,
                "message": f"{alert_type} from {source_ip}",
                "source_ip": source_ip,
                "created_at": created_at,
            }
        ]
    )


def add_device(ip, first_seen, last_seen, hostname=None):
    with database.get_connection() as connection:
        connection.execute(
            """
            INSERT INTO devices (ip_address, mac_address, first_seen, last_seen, hostname)
            VALUES (?, NULL, ?, ?, ?)
            """,
            [ip, first_seen, last_seen, hostname],
        )


def add_packets(source_ip, count, captured_at="2026-12-25 23:00:00"):
    with database.get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO packets (captured_at, source_ip, destination_ip, protocol, packet_length)
            VALUES (?, ?, '192.168.1.1', 'TCP', 60)
            """,
            [(captured_at, source_ip)] * count,
        )


class SummaryTimeTests(unittest.TestCase):
    def test_time_of_day_is_parsed(self):
        self.assertEqual(parse_summary_time("08:00"), (8, 0))
        self.assertEqual(parse_summary_time(" 7:30 "), (7, 30))
        self.assertEqual(parse_summary_time("23:59"), (23, 59))

        for value in ("24:00", "8", "08:60", "eight", "08:00:00", ""):
            with self.subTest(value=value):
                self.assertIsNone(parse_summary_time(value))

    def test_time_is_read_from_the_environment(self):
        self.assertIsNone(NetWatchConfig.from_environment({}).summary_time)
        self.assertEqual(
            NetWatchConfig.from_environment(
                {"NETWATCH_SUMMARY_TIME": " 08:00 "}
            ).summary_time,
            "08:00",
        )


class CollectSummaryTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_last_24_hours_are_summarized(self):
        add_alert("CRITICAL", "SYN_FLOOD", "192.168.1.35")
        add_alert("HIGH", "PORT_SCAN", "192.168.1.35")
        add_alert("HIGH", "PORT_SCAN", "192.168.1.40")
        # Daha eski: özete girmez.
        add_alert("HIGH", "PORT_SCAN", "192.168.1.40", "2026-12-24 07:00:00")

        add_device("192.168.1.10", "2026-12-01 10:00:00", "2026-12-26 07:59:00")
        add_device(
            "192.168.1.77", "2026-12-25 21:00:00", "2026-12-26 07:00:00", "pixel-7"
        )
        add_device("192.168.1.90", "2026-11-01 10:00:00", "2026-11-02 10:00:00")

        add_packets("192.168.1.10", 30)
        add_packets("192.168.1.77", 5)
        # İnternetteki sunucu: paket sayısına girer, cihaz listesine girmez.
        add_packets("8.8.8.8", 40)
        add_packets("192.168.1.90", 50, "2026-12-20 10:00:00")

        data = collect_summary(NOW)

        self.assertEqual(data["start"], "2026-12-25 08:00:00")
        self.assertEqual(data["alerts"], 3)
        self.assertEqual(data["severities"]["HIGH"], 2)
        self.assertEqual(data["top_types"][0], ("PORT_SCAN", 2))
        self.assertEqual(data["top_sources"][0], ("192.168.1.35", 2))
        self.assertEqual(data["unseen_alerts"], 4)
        self.assertEqual((data["active_devices"], data["new_device_count"]), (2, 1))
        self.assertEqual(data["new_devices"], [("192.168.1.77", "pixel-7")])
        self.assertEqual(data["packets"], 75)
        self.assertEqual(data["busiest"][0], ("192.168.1.10", 30))

        title, text = format_summary(data)

        self.assertEqual(title, "NetWatch daily summary: 3 alerts, 1 new device")
        self.assertIn("Alerts: 3 (Critical 1, High 2)", text)
        self.assertIn("Most common: PORT SCAN 2, SYN FLOOD 1", text)
        self.assertIn("New: 192.168.1.77 (pixel-7)", text)
        self.assertIn(
            "Busiest devices (packets sent): 192.168.1.10 (30), 192.168.1.77 (5)", text
        )
        # HTTP başlığına (ntfy Title) yazılabilir olmalı.
        title.encode("ascii")

    def test_quiet_day(self):
        title, text = format_summary(collect_summary(NOW))

        self.assertEqual(title, "NetWatch daily summary: all quiet")
        self.assertIn("Alerts: none", text)
        self.assertIn("Packets: 0", text)

    def test_many_new_devices_are_shortened(self):
        for number in range(13):
            add_device(
                f"192.168.1.{100 + number}",
                "2026-12-25 21:00:00",
                "2026-12-26 07:00:00",
            )

        _, text = format_summary(collect_summary(NOW))

        self.assertIn("and 3 more", text)

    def test_last_sent_day_is_kept(self):
        self.assertIsNone(read_last_sent())

        save_last_sent("2026-12-25")
        save_last_sent("2026-12-26")

        self.assertEqual(read_last_sent(), "2026-12-26")


class ScheduledSummaryTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        self.now = NOW.replace(hour=7, minute=59)
        self.emails = []
        self.pushes = []

    def make_notifier(self, **options):
        settings = {
            "email": SETTINGS,
            "sender": lambda settings, message: self.emails.append(message),
            "push": NTFY,
            "push_sender": lambda settings, body, headers: self.pushes.append(
                (body, headers)
            ),
            "summary_time": "08:00",
            "now": lambda: self.now,
            "clock": FakeClock(),
        }
        notifier = AlertNotifier(**{**settings, **options})
        notifier.check()
        return notifier

    def run_check(self, notifier):
        notifier.check()

        if notifier.summary_thread is not None:
            notifier.summary_thread.join(5)

    def test_summary_is_sent_once_a_day_at_the_set_time(self):
        notifier = self.make_notifier()
        self.run_check(notifier)

        self.assertEqual(self.emails, [])

        self.now = NOW

        with self.assertLogs("netwatch.notifier", "INFO"):
            self.run_check(notifier)

        self.assertEqual(len(self.emails), 1)
        self.assertEqual(len(self.pushes), 1)
        self.assertIn("daily summary", self.emails[0]["Subject"])
        self.assertEqual(self.pushes[0][1]["Tags"], "bar_chart")

        self.now = NOW.replace(hour=20)
        self.run_check(notifier)

        self.assertEqual(len(self.emails), 1)

        # Yeniden başlatılan NetWatch aynı gün tekrar göndermez.
        self.run_check(self.make_notifier())

        self.assertEqual(len(self.emails), 1)

        self.now = NOW.replace(day=27)

        with self.assertLogs("netwatch.notifier", "INFO"):
            self.run_check(notifier)

        self.assertEqual(len(self.emails), 2)

    def test_summary_is_sent_when_netwatch_starts_later_that_day(self):
        self.now = NOW.replace(hour=11)

        with self.assertLogs("netwatch.notifier", "INFO"):
            self.run_check(self.make_notifier())

        self.assertEqual(len(self.pushes), 1)

    def test_failed_summary_is_not_retried_every_second(self):
        def fail(settings, message):
            raise smtplib.SMTPServerDisconnected("closed")

        self.now = NOW
        notifier = AlertNotifier(
            email=SETTINGS,
            sender=fail,
            summary_time="08:00",
            now=lambda: self.now,
        )

        with self.assertLogs("netwatch.notifier", "WARNING") as logs:
            self.run_check(notifier)

        self.assertNotIn("app-password", " ".join(logs.output))
        self.assertEqual(read_last_sent(), "2026-12-26")

    def test_summary_needs_a_valid_time_and_a_channel(self):
        with self.assertLogs("netwatch.notifier", "WARNING"):
            no_channel = AlertNotifier(summary_time="08:00")

        self.assertFalse(no_channel.describe()["summary_enabled"])
        self.assertIn("email or phone", no_channel.describe()["summary_problem"])

        with self.assertLogs("netwatch.notifier", "WARNING"):
            bad_time = AlertNotifier(email=SETTINGS, summary_time="8 am")

        self.assertIn("08:00", bad_time.describe()["summary_problem"])
        self.assertEqual(bad_time.send_test_summary()[0], 400)

        status = self.make_notifier().describe()

        self.assertEqual(status["summary_time"], "08:00")
        self.assertEqual(status["summary_channels"], ["email", "phone"])

    def test_summary_can_be_sent_from_the_settings_page(self):
        notifier = self.make_notifier()

        status, result = notifier.send_test_summary()

        self.assertEqual((status, result["channels"]), (200, ["email", "phone"]))
        self.assertEqual(notifier.send_test_summary()[0], 429)
        # Test gönderimi günlük özeti engellemez.
        self.assertIsNone(read_last_sent())

        notifier.clock.now += 60

        def fail(settings, body, headers):
            raise urllib.error.HTTPError(NTFY.url, 404, "Not Found", {}, None)

        notifier.channels["phone"].sender = fail

        with self.assertLogs("netwatch.notifier", "WARNING"):
            status, result = notifier.send_test_summary()

        self.assertEqual(status, 502)
        self.assertIn("not found", result["error"])
        self.assertNotIn("netwatch-summary-test", result["error"])

    def test_json_webhook_gets_the_numbers(self):
        notifier = self.make_notifier(
            push=PushSettings(url="https://example.com/hook", format="json")
        )
        notifier.send_summary(NOW)

        payload = json.loads(self.pushes[0][0])

        self.assertEqual(payload["summary"]["alerts"], 0)
        self.assertIn("all quiet", payload["title"])


class SummaryApiTests(unittest.TestCase):
    def test_summary_button_only_from_the_netwatch_page(self):
        from app import get_services
        from tests.support import create_test_app

        app = create_test_app(self, push=NTFY, summary_time="08:00")
        client = app.test_client()
        sent = []
        get_services(app).notifier.channels["phone"].sender = lambda *args: sent.append(
            args
        )

        self.assertEqual(
            client.post(
                "/api/notifications/test-summary",
                json={},
                headers={"Origin": "https://evil.example"},
            ).status_code,
            403,
        )
        self.assertEqual(sent, [])

        response = client.post("/api/notifications/test-summary", json={})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(sent), 1)
        self.assertEqual(
            client.get("/api/notifications").get_json()["summary_time"], "08:00"
        )


if __name__ == "__main__":
    unittest.main()
