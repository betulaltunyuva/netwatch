import unittest
from unittest import mock

import database
from config import NetWatchConfig, read_email_settings
from notifier import (
    MAX_ALERTS_PER_EMAIL,
    AlertNotifier,
    EmailSettings,
    build_email,
    normalize_severity,
    send_email,
    severities_from,
)
from tests.support import use_temporary_database

SETTINGS = EmailSettings(
    host="smtp.example.com",
    recipients=("me@example.com",),
    username="me@example.com",
    password="app-password",
)


def save_alert(severity="CRITICAL", alert_type="SYN_FLOOD", source_ip="192.168.1.50"):
    database.save_alerts(
        [
            {
                "alert_type": alert_type,
                "severity": severity,
                "message": f"{alert_type} from {source_ip}",
                "source_ip": source_ip,
                "created_at": "2026-12-23 10:00:00",
            }
        ]
    )


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class EmailSettingsTests(unittest.TestCase):
    def test_email_is_off_without_server_or_recipient(self):
        self.assertIsNone(read_email_settings({}))
        self.assertIsNone(
            read_email_settings({"NETWATCH_SMTP_HOST": "smtp.example.com"})
        )
        self.assertIsNone(read_email_settings({"NETWATCH_EMAIL_TO": "me@example.com"}))
        self.assertIsNone(NetWatchConfig.from_environment({}).email)

    def test_settings_are_read_from_the_environment(self):
        settings = read_email_settings(
            {
                "NETWATCH_SMTP_HOST": "smtp.example.com",
                "NETWATCH_EMAIL_TO": "me@example.com, you@example.com",
                "NETWATCH_SMTP_USER": "me@example.com",
                "NETWATCH_SMTP_PASSWORD": "app-password",
            }
        )

        self.assertEqual(settings.recipients, ("me@example.com", "you@example.com"))
        self.assertEqual((settings.port, settings.security), (587, "starttls"))
        self.assertEqual(settings.from_address, "me@example.com")
        # Parola günlüğe veya hata mesajına düşmez.
        self.assertNotIn("app-password", repr(settings))
        self.assertNotIn("app-password", repr(NetWatchConfig.from_environment({})))

    def test_port_follows_the_security_mode(self):
        base = {
            "NETWATCH_SMTP_HOST": "smtp.example.com",
            "NETWATCH_EMAIL_TO": "me@example.com",
        }

        self.assertEqual(
            read_email_settings({**base, "NETWATCH_SMTP_SECURITY": "SSL"}).port, 465
        )
        self.assertEqual(
            read_email_settings({**base, "NETWATCH_SMTP_SECURITY": "none"}).port, 25
        )
        self.assertEqual(
            read_email_settings({**base, "NETWATCH_SMTP_PORT": "x"}).port, 587
        )
        self.assertEqual(
            read_email_settings({**base, "NETWATCH_SMTP_PORT": "2525"}).port, 2525
        )

    def test_password_is_never_sent_without_encryption(self):
        settings = EmailSettings(
            host="smtp.example.com",
            recipients=("me@example.com",),
            security="none",
            username="me",
            password="secret",
        )

        self.assertIsNotNone(settings.check())
        self.assertIsNotNone(EmailSettings("h", ("a@b.c",), security="tls").check())
        self.assertIsNone(SETTINGS.check())

        with self.assertLogs("netwatch.notifier", level="WARNING"):
            notifier = AlertNotifier(email=settings)

        self.assertIsNone(notifier.email)

    def test_severity_levels(self):
        self.assertEqual(normalize_severity(" high "), "HIGH")
        self.assertEqual(normalize_severity("loud"), "CRITICAL")
        self.assertEqual(severities_from("HIGH"), ["HIGH", "CRITICAL"])
        self.assertEqual(
            NetWatchConfig.from_environment(
                {"NETWATCH_NOTIFY_SEVERITY": "medium"}
            ).notify_severity,
            "MEDIUM",
        )


class EmailMessageTests(unittest.TestCase):
    def alert(self, number, severity="CRITICAL"):
        return {
            "id": number,
            "alert_type": "SYN_FLOOD",
            "severity": severity,
            "message": f"Possible SYN flood number {number}.",
            "source_ip": "192.168.1.50",
            "created_at": "2026-12-23 10:00:00",
        }

    def test_one_alert(self):
        message = build_email(SETTINGS, [self.alert(1)])

        self.assertEqual(message["Subject"], "NetWatch CRITICAL alert: SYN_FLOOD")
        self.assertEqual(message["To"], "me@example.com")
        self.assertIn("Possible SYN flood number 1.", message.get_content())
        self.assertIn("from 192.168.1.50", message.get_content())

    def test_many_alerts_are_listed_up_to_the_limit(self):
        alerts = [self.alert(number) for number in range(MAX_ALERTS_PER_EMAIL + 5)]

        body = build_email(SETTINGS, alerts).get_content()

        self.assertEqual(
            build_email(SETTINGS, alerts)["Subject"],
            f"NetWatch: {len(alerts)} new alerts",
        )
        self.assertIn(f"number {MAX_ALERTS_PER_EMAIL - 1}.", body)
        self.assertNotIn(f"number {MAX_ALERTS_PER_EMAIL}.", body)
        self.assertIn("... and 5 more.", body)


class SmtpTests(unittest.TestCase):
    def test_starttls_then_login(self):
        with mock.patch("notifier.smtplib.SMTP") as smtp:
            send_email(
                SETTINGS, build_email(SETTINGS, [EmailMessageTests.alert(None, 1)])
            )

        client = smtp.return_value

        smtp.assert_called_once_with("smtp.example.com", 587, timeout=15)
        client.starttls.assert_called_once()
        client.login.assert_called_once_with("me@example.com", "app-password")
        client.send_message.assert_called_once()

    def test_ssl_connection(self):
        settings = EmailSettings(
            "smtp.example.com", ("me@example.com",), port=465, security="ssl"
        )

        with mock.patch("notifier.smtplib.SMTP_SSL") as smtp_ssl:
            send_email(
                settings, build_email(settings, [EmailMessageTests.alert(None, 1)])
            )

        client = smtp_ssl.return_value

        self.assertEqual(smtp_ssl.call_args.args, ("smtp.example.com", 465))
        client.starttls.assert_not_called()
        client.login.assert_not_called()
        client.send_message.assert_called_once()


class AlertNotifierTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        self.sent = []
        self.clock = FakeClock()

    def make_notifier(self, **options):
        notifier = AlertNotifier(
            email=SETTINGS,
            sender=lambda settings, message: self.sent.append(message),
            clock=self.clock,
            **options,
        )
        self.addCleanup(self.wait_for_email, notifier)
        return notifier

    def wait_for_email(self, notifier):
        if notifier.email_thread is not None:
            notifier.email_thread.join(5)

    def test_only_new_alerts_of_the_chosen_level_are_reported(self):
        save_alert()  # NetWatch açılmadan önceki uyarı bildirilmez.
        notifier = self.make_notifier()

        self.assertEqual(notifier.check(), [])

        save_alert(severity="HIGH", alert_type="PORT_SCAN")
        save_alert(severity="CRITICAL", alert_type="SYN_FLOOD")

        alerts = notifier.check()
        self.wait_for_email(notifier)

        self.assertEqual([alert["alert_type"] for alert in alerts], ["SYN_FLOOD"])
        self.assertEqual(notifier.check(), [])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual(self.sent[0]["Subject"], "NetWatch CRITICAL alert: SYN_FLOOD")

    def test_lower_minimum_level_includes_higher_levels(self):
        notifier = self.make_notifier(minimum_severity="HIGH")
        notifier.check()

        save_alert(severity="MEDIUM", alert_type="HIGH_DNS_TRAFFIC")
        save_alert(severity="HIGH", alert_type="PORT_SCAN")
        save_alert(severity="CRITICAL", alert_type="SYN_FLOOD")

        self.assertEqual(
            [alert["alert_type"] for alert in notifier.check()],
            ["PORT_SCAN", "SYN_FLOOD"],
        )

    def test_at_most_one_email_per_minute(self):
        notifier = self.make_notifier()
        notifier.check()

        save_alert(source_ip="192.168.1.50")
        notifier.check()
        self.wait_for_email(notifier)

        # Bir dakika dolmadan gelen uyarılar bekletilir...
        self.clock.now += 30
        save_alert(source_ip="192.168.1.51")
        notifier.check()
        save_alert(source_ip="192.168.1.52")
        notifier.check()
        self.wait_for_email(notifier)

        self.assertEqual(len(self.sent), 1)
        self.assertEqual(len(notifier.pending_email), 2)

        # ...ve dakika dolunca tek e-postada gönderilir.
        self.clock.now += 31
        notifier.check()
        self.wait_for_email(notifier)

        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1]["Subject"], "NetWatch: 2 new alerts")
        self.assertEqual(notifier.pending_email, [])

    def test_failed_email_is_logged_without_details(self):
        def fail(settings, message):
            raise OSError("connection refused: app-password")

        notifier = AlertNotifier(email=SETTINGS, sender=fail, clock=self.clock)
        notifier.check()
        save_alert()

        with self.assertLogs("netwatch.notifier", level="WARNING") as logs:
            notifier.check()
            notifier.email_thread.join(5)

        self.assertIn("smtp.example.com:587", logs.output[0])
        self.assertNotIn("app-password", logs.output[0])

    def test_without_email_alerts_are_still_returned_for_the_dashboard(self):
        notifier = AlertNotifier()
        notifier.check()
        save_alert()

        self.assertEqual(len(notifier.check()), 1)
        self.assertIsNone(notifier.email_thread)


class DashboardNotificationTests(unittest.TestCase):
    def test_new_alerts_are_sent_to_the_dashboard(self):
        from app import get_services, send_alert_notifications
        from tests.support import create_test_app

        app = create_test_app(self)
        services = get_services(app)

        with mock.patch.object(services.socketio, "emit") as emit:
            send_alert_notifications(services)
            save_alert()
            send_alert_notifications(services)
            send_alert_notifications(services)

        emit.assert_called_once()
        event, payload = emit.call_args.args
        self.assertEqual(event, "alert_notification")
        self.assertEqual(payload["alerts"][0]["alert_type"], "SYN_FLOOD")


if __name__ == "__main__":
    unittest.main()
