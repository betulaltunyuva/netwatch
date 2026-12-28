import os
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest import mock

import live
from database import get_connection, save_alerts, save_packets
from tests.support import use_temporary_database

OLD_DEVICE = "192.168.1.50"
ACTIVE_DEVICE = "192.168.1.51"


def days_ago(days):
    return (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def add_records(source_ip, seen_at):
    """Bir cihaz için birer paket, uyarı, cihaz ve alan adı kaydı ekler."""

    save_packets(
        [
            {
                "captured_at": seen_at,
                "source_ip": source_ip,
                "destination_ip": "203.0.113.5",
                "protocol": "TCP",
                "source_port": 50000,
                "destination_port": 443,
                "packet_length": 60,
            }
        ]
    )
    save_alerts(
        [
            {
                "alert_type": "PORT_SCAN",
                "severity": "HIGH",
                "message": "test",
                "source_ip": source_ip,
                "created_at": seen_at,
            }
        ]
    )

    with get_connection() as connection:
        connection.execute(
            "INSERT INTO devices (ip_address, first_seen, last_seen, packet_count) "
            "VALUES (?, ?, ?, 1)",
            (source_ip, seen_at, seen_at),
        )
        connection.execute(
            "INSERT INTO domain_visits (device_ip, domain, source, period_start, "
            "first_seen, last_seen, hit_count) VALUES (?, 'example.com', 'DNS', ?, ?, ?, 1)",
            (source_ip, seen_at, seen_at, seen_at),
        )


def remaining():
    """Her tabloda kaydı kalan cihazlar."""

    with get_connection() as connection:
        return {
            table: sorted(
                row[0] for row in connection.execute(f"SELECT {column} FROM {table}")
            )
            for table, column in (
                ("packets", "source_ip"),
                ("alerts", "source_ip"),
                ("devices", "ip_address"),
                ("domain_visits", "device_ip"),
            )
        }


class AutomaticCleanupTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        add_records(OLD_DEVICE, days_ago(31))
        add_records(ACTIVE_DEVICE, days_ago(29))

    def cleanup(self, retention_days):
        with mock.patch.dict(os.environ, {"NETWATCH_RETENTION_DAYS": retention_days}):
            return live.run_automatic_cleanup()

    def test_only_records_older_than_the_retention_period_are_deleted(self):
        with self.assertLogs("netwatch.live", "INFO") as logs:
            result = self.cleanup("30")

        self.assertEqual(
            result,
            {
                "retention_days": 30,
                "deleted_packets": 1,
                "deleted_alerts": 1,
                "deleted_devices": 1,
                "deleted_domains": 1,
            },
        )
        for table, devices in remaining().items():
            self.assertEqual(devices, [ACTIVE_DEVICE], table)
        self.assertIn("1 packets, 1 alerts, 1 devices", logs.output[0])

        # İkinci çalıştırma silecek bir şey bulmaz ve günlüğe yazmaz.
        with self.assertNoLogs("netwatch.live", "INFO"):
            self.assertEqual(self.cleanup("30")["deleted_packets"], 0)

    def test_zero_turns_automatic_cleanup_off(self):
        self.assertIsNone(self.cleanup("0"))

        for table, devices in remaining().items():
            self.assertEqual(devices, [OLD_DEVICE, ACTIVE_DEVICE], table)

    def test_period_saved_on_the_settings_page_is_used(self):
        with get_connection() as connection:
            connection.execute(
                "INSERT INTO settings VALUES ('netwatch.RETENTION_DAYS', '60')"
            )

        self.assertEqual(self.cleanup("1")["retention_days"], 60)
        self.assertEqual(remaining()["packets"], [OLD_DEVICE, ACTIVE_DEVICE])


class StopLoop(BaseException):
    """Sonsuz döngüyü testte durdurur."""


class LiveLoopTests(unittest.TestCase):
    def run_loop(self, clock_values, monitor=None, notifier=None):
        """
        Döngüyü her saat değeri için bir tur çalıştırır; gönderilen
        olayları ve kaç kez temizlik yapıldığını döndürür.
        """

        clock = SimpleNamespace(now=clock_values[0])
        turns = iter(clock_values[1:])
        events = []

        def sleep(seconds):
            try:
                clock.now = next(turns)
            except StopIteration:
                raise StopLoop from None

        services = SimpleNamespace(
            monitor=monitor or mock.Mock(),
            notifier=notifier,
            socketio=SimpleNamespace(
                emit=lambda name, data: events.append(name), sleep=sleep
            ),
        )

        with (
            mock.patch("live.get_services", return_value=services),
            mock.patch("live.monotonic", lambda: clock.now),
            mock.patch("live.run_automatic_cleanup") as cleanup,
            self.assertRaises(StopLoop),
        ):
            live.send_network_updates(None)

        return events, cleanup.call_count

    def test_cleanup_runs_at_start_and_then_once_an_hour(self):
        # Saat bilgisayarın açılışından sayılır: yeni açılmış bir
        # bilgisayarda da ilk temizlik beklemeden yapılır.
        self.assertEqual(self.run_loop([40, 41, 42])[1], 1)
        self.assertEqual(self.run_loop([40, 3639, 3640, 3641])[1], 2)

    def test_one_failed_turn_does_not_stop_live_updates(self):
        monitor = mock.Mock()
        monitor.get_summary.side_effect = [RuntimeError("boom"), {}, {}]

        with self.assertLogs("netwatch.live", "ERROR") as logs:
            events, _cleanups = self.run_loop([10, 11, 12], monitor=monitor)

        self.assertEqual(events, ["network_update", "network_update"])
        self.assertEqual(monitor.flush_database.call_count, 3)
        self.assertEqual(len(logs.output), 1)

    def test_new_alerts_reach_the_dashboard(self):
        notifier = mock.Mock()
        notifier.check.side_effect = [[], [{"id": 1}]]

        events, _cleanups = self.run_loop([10, 11], notifier=notifier)

        self.assertEqual(
            events, ["network_update", "network_update", "alert_notification"]
        )


if __name__ == "__main__":
    unittest.main()
