import importlib.util
import unittest

from config import NetWatchConfig
from mailer import EmailSettings
from notification_settings import (
    read_notification_settings,
    reset_notification_form,
    save_notification_form,
    validate_form,
)
from notifier import AlertNotifier
from push import PushSettings
from tests.support import make_temporary_directory, use_temporary_database

FLASK_AVAILABLE = importlib.util.find_spec("flask_socketio") is not None

GOOD_FORM = {
    "minimum_severity": "high",
    "summary_time": "8:05",
    "email_host": "smtp.example.com",
    "email_port": "587",
    "email_security": "starttls",
    "email_username": "me@example.com",
    "email_sender": "",
    "email_recipients": ["me@example.com", "family@example.com"],
}

ENVIRONMENT_EMAIL = EmailSettings(
    host="smtp.example.com",
    recipients=("me@example.com",),
    username="me@example.com",
    password="app-password",
)


def make_config(test, **options):
    return NetWatchConfig(
        data_dir=make_temporary_directory(test),
        log_dir=None,
        secret_key="test",
        **options,
    )


class ValidationTests(unittest.TestCase):
    def test_good_values_are_cleaned(self):
        form, errors = validate_form(GOOD_FORM)

        self.assertEqual(errors, {})
        self.assertEqual(form["minimum_severity"], "HIGH")
        self.assertEqual(form["summary_time"], "08:05")
        self.assertEqual(form["email_port"], 587)
        self.assertEqual(
            form["email_recipients"], ["me@example.com", "family@example.com"]
        )

    def test_empty_form_turns_email_and_summary_off(self):
        form, errors = validate_form({"minimum_severity": "CRITICAL"})

        self.assertEqual(errors, {})
        self.assertEqual(form["email_host"], "")
        self.assertEqual(form["summary_time"], "")
        # Port boşsa güvenlik türünün olağan portu kullanılır.
        self.assertEqual(
            validate_form({"minimum_severity": "LOW", "email_security": "ssl"})[0][
                "email_port"
            ],
            465,
        )

    def test_wrong_values_are_explained_per_field(self):
        _form, errors = validate_form(
            {
                "minimum_severity": "loud",
                "summary_time": "25:00",
                "email_host": "smtp.example.com/evil",
                "email_port": "70000",
                "email_security": "tls13",
                "email_sender": "not an address",
                "email_recipients": "me@example.com\nnot-an-address",
            }
        )

        self.assertEqual(
            set(errors),
            {
                "minimum_severity",
                "summary_time",
                "email_host",
                "email_port",
                "email_security",
                "email_sender",
                "email_recipients",
            },
        )
        self.assertIn("not-an-address", errors["email_recipients"])

    def test_addresses_cannot_add_email_headers(self):
        for address in (
            "me@example.com\r\nBcc: someone@example.com",
            "me@example.com, other@example.com",
            "Me <me@example.com>",
        ):
            _form, errors = validate_form(
                {"minimum_severity": "CRITICAL", "email_sender": address}
            )
            self.assertIn("email_sender", errors, address)

        _form, errors = validate_form(
            {
                "minimum_severity": "CRITICAL",
                "email_username": "me\r\nRCPT TO:<x@example.com>",
            }
        )
        self.assertIn("email_username", errors)

    def test_server_and_recipients_go_together(self):
        _form, errors = validate_form(
            {"minimum_severity": "CRITICAL", "email_host": "smtp.example.com"}
        )
        self.assertIn("email_recipients", errors)

        _form, errors = validate_form(
            {"minimum_severity": "CRITICAL", "email_recipients": ["me@example.com"]}
        )
        self.assertIn("email_host", errors)

    def test_too_many_recipients_and_wrong_types_are_rejected(self):
        many = [f"user{number}@example.com" for number in range(11)]

        self.assertIn(
            "email_recipients",
            validate_form({**GOOD_FORM, "email_recipients": many})[1],
        )
        self.assertIn(
            "email_host", validate_form({**GOOD_FORM, "email_host": ["x"]})[1]
        )
        self.assertIn("email_port", validate_form({**GOOD_FORM, "email_port": True})[1])
        self.assertEqual(
            validate_form(["not", "a", "form"])[1],
            {"form": "The request is not valid."},
        )


class StorageTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_environment_is_used_until_the_page_saves(self):
        config = make_config(
            self,
            notify_severity="HIGH",
            email=ENVIRONMENT_EMAIL,
            smtp_host="smtp.example.com",
            smtp_password="app-password",
            summary_time="07:30",
        )

        settings = read_notification_settings(config)

        self.assertEqual(settings.source, "environment")
        self.assertEqual(settings.minimum_severity, "HIGH")
        self.assertEqual(settings.email.password, "app-password")
        self.assertEqual(settings.summary_time, "07:30")

        self.assertEqual(save_notification_form({**GOOD_FORM, "summary_time": ""}), {})

        settings = read_notification_settings(config)

        self.assertEqual(settings.source, "saved")
        self.assertEqual(
            settings.email.recipients, ("me@example.com", "family@example.com")
        )
        # Aynı sunucu: ortam değişkenindeki parola kullanılır.
        self.assertEqual(settings.email.password, "app-password")
        self.assertIsNone(settings.password_problem)
        self.assertIsNone(settings.summary_time)
        self.assertNotIn("password", settings.form)

        reset_notification_form()

        self.assertEqual(read_notification_settings(config).source, "environment")

    def test_incomplete_environment_still_fills_the_form(self):
        # Alıcı yok: e-posta kapalıdır, ama form diğer değerleri gösterir.
        # Sayfadan yalnızca alıcı eklenip kaydedilince ayarlar doğru kalır.
        config = NetWatchConfig.from_environment(
            {
                "NETWATCH_DATA_DIR": str(make_temporary_directory(self)),
                "NETWATCH_SMTP_HOST": "smtp.example.com",
                "NETWATCH_SMTP_SECURITY": "ssl",
                "NETWATCH_SMTP_USER": "me@example.com",
                "NETWATCH_SMTP_PASSWORD": "app-password",
                "NETWATCH_EMAIL_FROM": "netwatch@example.com",
            }
        )

        settings = read_notification_settings(config)

        self.assertIsNone(settings.email)
        self.assertEqual(settings.form["email_host"], "smtp.example.com")
        self.assertEqual(settings.form["email_port"], 465)
        self.assertEqual(settings.form["email_security"], "ssl")
        self.assertEqual(settings.form["email_username"], "me@example.com")
        self.assertEqual(settings.form["email_sender"], "netwatch@example.com")
        self.assertNotIn("app-password", repr(config))

        self.assertEqual(
            save_notification_form(
                {**settings.form, "email_recipients": ["me@example.com"]}
            ),
            {},
        )

        email = read_notification_settings(config).email

        self.assertEqual((email.port, email.security), (465, "ssl"))
        self.assertEqual(email.password, "app-password")

    def test_password_is_only_sent_to_the_environment_server(self):
        config = make_config(
            self, smtp_host="smtp.example.com", smtp_password="app-password"
        )

        save_notification_form({**GOOD_FORM, "email_host": "mail.attacker.test"})

        settings = read_notification_settings(config)

        self.assertIsNone(settings.email.password)
        self.assertIn("NETWATCH_SMTP_HOST", settings.password_problem)
        self.assertNotIn("app-password", settings.password_problem)

        # Büyük/küçük harf farkı aynı sunucudur.
        save_notification_form({**GOOD_FORM, "email_host": "SMTP.Example.com"})

        self.assertEqual(
            read_notification_settings(config).email.password, "app-password"
        )

    def test_wrong_values_save_nothing(self):
        errors = save_notification_form({**GOOD_FORM, "email_port": "0"})

        self.assertIn("email_port", errors)
        self.assertEqual(
            read_notification_settings(make_config(self)).source, "environment"
        )


class ConfigureTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)

    def test_changes_apply_without_restart_and_keep_limits(self):
        notifier = AlertNotifier(email=ENVIRONMENT_EMAIL)
        notifier.channels["email"].pending.append({"id": 1})
        notifier.channels["email"].last_test = 123.0

        notifier.configure(
            minimum_severity="HIGH",
            email=EmailSettings(
                host="smtp2.example.com", recipients=("me@example.com",)
            ),
            push=PushSettings(url="https://ntfy.sh/netwatch-topic"),
            summary_time="08:00",
        )

        self.assertEqual(notifier.severities, ["HIGH", "CRITICAL"])
        self.assertEqual(notifier.email.host, "smtp2.example.com")
        # Bekleyen uyarılar ve test sınırı yeni kanala geçer.
        self.assertEqual(notifier.channels["email"].pending, [{"id": 1}])
        self.assertEqual(notifier.channels["email"].last_test, 123.0)
        self.assertEqual(notifier.describe()["summary_channels"], ["email", "phone"])

        notifier.configure()

        self.assertEqual(notifier.channels, {})
        self.assertFalse(notifier.describe()["summary_enabled"])


@unittest.skipUnless(FLASK_AVAILABLE, "Flask-SocketIO is not installed")
class NotificationApiTests(unittest.TestCase):
    def setUp(self):
        from app import get_services
        from tests.support import create_test_app

        self.app = create_test_app(
            self, smtp_host="smtp.example.com", smtp_password="app-password"
        )
        self.client = self.app.test_client()
        self.notifier = get_services(self.app).notifier
        self.sent = []
        self.notifier.sender = lambda settings, message: self.sent.append(
            (settings, message)
        )

    def test_saved_settings_apply_at_once_and_secrets_stay_hidden(self):
        with self.assertLogs("netwatch", "INFO"):
            response = self.client.post("/api/notifications", json=GOOD_FORM)

        data = response.get_json()

        self.assertEqual(response.status_code, 200)
        self.assertTrue(data["saved"])
        self.assertTrue(data["email_enabled"])
        self.assertEqual(data["source"], "saved")
        self.assertTrue(data["password_set"])
        self.assertTrue(data["summary_enabled"])
        self.assertNotIn("app-password", response.get_data(as_text=True))

        with self.assertLogs("netwatch", "INFO"):
            test_response = self.client.post("/api/notifications/test-email", json={})

        self.assertEqual(test_response.status_code, 200)
        self.assertEqual(self.sent[0][0].host, "smtp.example.com")
        self.assertEqual(self.sent[0][0].password, "app-password")

    def test_errors_are_returned_per_field(self):
        response = self.client.post(
            "/api/notifications", json={**GOOD_FORM, "email_sender": "x"}
        )

        self.assertEqual(response.status_code, 400)
        self.assertIn("email_sender", response.get_json()["errors"])
        self.assertFalse(
            self.client.get("/api/notifications").get_json()["email_enabled"]
        )

    def test_only_netwatch_pages_can_change_settings(self):
        foreign = self.client.post(
            "/api/notifications",
            json=GOOD_FORM,
            headers={"Origin": "https://evil.example"},
        )
        form = self.client.post(
            "/api/notifications", data="email_host=x", content_type="text/plain"
        )

        self.assertEqual(foreign.status_code, 403)
        self.assertEqual(form.status_code, 415)
        self.assertEqual(
            self.client.get("/api/notifications").get_json()["source"], "environment"
        )

    def test_reset_returns_to_environment_variables(self):
        with self.assertLogs("netwatch", "INFO"):
            self.client.post("/api/notifications", json=GOOD_FORM)
            response = self.client.post("/api/notifications/reset", json={})

        data = response.get_json()

        self.assertTrue(data["reset"])
        self.assertEqual(data["source"], "environment")
        self.assertFalse(data["email_enabled"])

    def test_saved_settings_are_used_after_restart(self):
        from app import create_app, get_services

        with self.assertLogs("netwatch", "INFO"):
            self.client.post("/api/notifications", json=GOOD_FORM)

        config = get_services(self.app).config
        restarted = create_app(config, monitor=get_services(self.app).monitor)

        self.assertEqual(get_services(restarted).notifier.minimum_severity, "HIGH")
        self.assertEqual(
            get_services(restarted).notifier.email.host, "smtp.example.com"
        )


if __name__ == "__main__":
    unittest.main()
