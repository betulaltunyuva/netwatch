import json
import ssl
import threading
import unittest
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

from channels import PUSH_INTERVAL_SECONDS
from config import NetWatchConfig, read_push_settings
from notifier import AlertNotifier
from push import (
    MAX_ALERTS_PER_PUSH,
    PushSettings,
    build_push,
    describe_push_error,
    detect_push_format,
    send_push,
)
from tests.support import use_temporary_database
from tests.test_notifier import FakeClock, save_alert

SECRET_TOPIC = "netwatch-k3y-9f2a7c"
NTFY = PushSettings(url=f"https://ntfy.sh/{SECRET_TOPIC}", format="ntfy")


def alert(severity="CRITICAL", message="SYN flood from 192.168.1.50"):
    return {
        "alert_type": "SYN_FLOOD",
        "severity": severity,
        "message": message,
        "source_ip": "192.168.1.50",
        "created_at": "2026-12-25 10:00:00",
    }


class PushSettingsTests(unittest.TestCase):
    def test_service_is_detected_from_the_address(self):
        cases = {
            "https://ntfy.sh/my-topic": "ntfy",
            "https://discord.com/api/webhooks/1/abc": "discord",
            "https://hooks.slack.com/services/T/B/x": "slack",
            "https://example.com/hook": "json",
            "https://discord.com/channels/1": "json",
        }

        for url, expected in cases.items():
            with self.subTest(url=url):
                self.assertEqual(detect_push_format(url), expected)

    def test_settings_are_read_from_the_environment(self):
        self.assertIsNone(read_push_settings({}))
        self.assertIsNone(NetWatchConfig.from_environment({}).push)

        settings = read_push_settings(
            {
                "NETWATCH_PUSH_URL": "https://push.example.com/netwatch",
                "NETWATCH_PUSH_FORMAT": "NTFY",
                "NETWATCH_PUSH_TOKEN": "tk_secret",
            }
        )

        self.assertEqual((settings.format, settings.token), ("ntfy", "tk_secret"))
        # Adres ve anahtar günlüğe düşmez.
        self.assertNotIn("tk_secret", repr(settings))
        self.assertNotIn("push.example.com/netwatch", repr(settings))

    def test_only_https_except_on_the_local_network(self):
        good = [
            "https://ntfy.sh/topic",
            "http://192.168.1.10:8080/topic",
            "http://localhost/topic",
            "http://ntfy.local/topic",
        ]
        bad = ["http://ntfy.sh/topic", "ftp://example.com/x", "not a url"]

        for url in good:
            with self.subTest(url=url):
                self.assertIsNone(PushSettings(url=url, format="ntfy").check())

        for url in bad:
            with self.subTest(url=url):
                self.assertIsNotNone(PushSettings(url=url, format="ntfy").check())

        self.assertIn(
            "NETWATCH_PUSH_FORMAT",
            PushSettings(url="https://ntfy.sh/t", format="telegram").check(),
        )


class PushMessageTests(unittest.TestCase):
    def test_ntfy_gets_a_title_and_priority(self):
        body, headers = build_push(NTFY, [alert("CRITICAL"), alert("HIGH")])

        self.assertEqual(headers["Title"], "NetWatch: 2 alerts (highest CRITICAL)")
        self.assertEqual(headers["Priority"], "5")
        self.assertIn("[CRITICAL] SYN flood", body.decode("utf-8"))
        self.assertNotIn("Authorization", headers)

        _, headers = build_push(
            PushSettings(url=NTFY.url, format="ntfy", token="tk_secret"),
            [alert("MEDIUM")],
        )

        self.assertEqual(headers["Priority"], "3")
        self.assertEqual(headers["Authorization"], "Bearer tk_secret")
        # HTTP başlıkları ASCII olmalıdır.
        headers["Title"].encode("ascii")

    def test_device_names_cannot_mention_everyone(self):
        hostile = alert(message="New device: @everyone <!channel> <script>")

        body, _ = build_push(
            PushSettings(url="https://discord.com/api/webhooks/1/x", format="discord"),
            [hostile],
        )
        payload = json.loads(body)

        self.assertEqual(payload["allowed_mentions"], {"parse": []})
        self.assertIn("@everyone", payload["content"])

        body, _ = build_push(
            PushSettings(url="https://hooks.slack.com/services/x", format="slack"),
            [hostile],
        )
        text = json.loads(body)["text"]

        self.assertNotIn("<!channel>", text)
        self.assertIn("&lt;!channel&gt;", text)

    def test_json_lists_the_alerts(self):
        body, headers = build_push(
            PushSettings(url="https://example.com/hook", format="json"), [alert()]
        )
        payload = json.loads(body)

        self.assertEqual(headers["Content-Type"], "application/json")
        self.assertEqual(payload["alerts"][0]["source_ip"], "192.168.1.50")

    def test_long_batches_are_shortened(self):
        body, _ = build_push(NTFY, [alert() for _ in range(MAX_ALERTS_PER_PUSH + 5)])
        text = body.decode("utf-8")

        self.assertEqual(text.count("[CRITICAL]"), MAX_ALERTS_PER_PUSH)
        self.assertIn("and 5 more", text)


class PushErrorTests(unittest.TestCase):
    def test_errors_are_explained_without_the_address(self):
        def http_error(code):
            return urllib.error.HTTPError(NTFY.url, code, "error", {}, None)

        cases = [
            (http_error(404), "not found"),
            (http_error(403), "refused"),
            (http_error(429), "limiting"),
            (http_error(302), "redirects"),
            (http_error(500), "HTTP 500"),
            (urllib.error.URLError(ssl.SSLError("bad cert")), "secure connection"),
            (urllib.error.URLError(TimeoutError("timed out")), "did not answer"),
            (urllib.error.URLError(ConnectionRefusedError()), "Could not connect"),
        ]

        for error, expected in cases:
            with self.subTest(expected=expected):
                text = describe_push_error(NTFY, error)

                self.assertIn(expected, text)
                self.assertNotIn(SECRET_TOPIC, text)


class RecordingHandler(BaseHTTPRequestHandler):
    requests: list[dict] = []
    status = 200

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        type(self).requests.append(
            {
                "path": self.path,
                "headers": dict(self.headers),
                "body": self.rfile.read(length),
            }
        )
        self.send_response(type(self).status)

        if type(self).status == 302:
            self.send_header("Location", "http://127.0.0.1:9/elsewhere")

        self.end_headers()

    def log_message(self, *args):
        pass


class SendPushTests(unittest.TestCase):
    def setUp(self):
        RecordingHandler.requests = []
        RecordingHandler.status = 200
        self.server = HTTPServer(("127.0.0.1", 0), RecordingHandler)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        port = self.server.server_address[1]
        self.settings = PushSettings(
            url=f"http://127.0.0.1:{port}/alerts", format="ntfy"
        )

    def test_notification_is_posted(self):
        send_push(self.settings, *build_push(self.settings, [alert()]))

        request = RecordingHandler.requests[0]

        self.assertEqual(request["path"], "/alerts")
        self.assertEqual(request["headers"]["Priority"], "5")
        self.assertIn(b"SYN flood", request["body"])

    def test_redirects_are_not_followed(self):
        RecordingHandler.status = 302

        with self.assertRaises(urllib.error.HTTPError) as caught:
            send_push(self.settings, *build_push(self.settings, [alert()]))

        self.assertEqual(caught.exception.code, 302)
        self.assertEqual(len(RecordingHandler.requests), 1)


class NotifierPushTests(unittest.TestCase):
    def setUp(self):
        use_temporary_database(self)
        self.clock = FakeClock()
        self.sent = []
        self.notifier = AlertNotifier(
            push=NTFY,
            push_sender=lambda settings, body, headers: self.sent.append(body),
            clock=self.clock,
        )
        self.notifier.check()

    def deliver(self):
        alerts = self.notifier.check()

        if self.notifier.channels["phone"].thread is not None:
            self.notifier.channels["phone"].thread.join(5)

        return alerts

    def test_first_alert_is_sent_at_once_then_batched(self):
        save_alert()
        self.deliver()

        self.assertEqual(len(self.sent), 1)

        save_alert()
        save_alert()
        self.clock.now += 5
        self.deliver()

        self.assertEqual(len(self.sent), 1)

        self.clock.now += PUSH_INTERVAL_SECONDS
        self.deliver()

        self.assertEqual(len(self.sent), 2)
        self.assertEqual(self.sent[1].decode("utf-8").count("[CRITICAL]"), 2)

    def test_lower_severities_are_not_sent(self):
        save_alert(severity="MEDIUM")
        self.deliver()

        self.assertEqual(self.sent, [])

    def test_failed_delivery_is_logged_without_the_address(self):
        def fail(settings, body, headers):
            raise urllib.error.URLError(ConnectionRefusedError())

        self.notifier.channels["phone"].sender = fail
        save_alert()

        with self.assertLogs("netwatch.notifier", "WARNING") as logs:
            self.deliver()

        self.assertNotIn(SECRET_TOPIC, " ".join(logs.output))

    def test_status_shows_only_the_service_and_server(self):
        status = self.notifier.describe()

        self.assertTrue(status["push_enabled"])
        self.assertEqual(status["push"], {"service": "ntfy", "host": "ntfy.sh"})
        self.assertNotIn(SECRET_TOPIC, json.dumps(status))

    def test_invalid_address_turns_phone_notifications_off(self):
        with self.assertLogs("netwatch.notifier", "WARNING"):
            notifier = AlertNotifier(
                push=PushSettings(url="http://ntfy.sh/topic", format="ntfy")
            )

        self.assertIsNone(notifier.push)
        self.assertIn("https", notifier.describe()["push_problem"])

    def test_test_notification(self):
        self.assertEqual(self.notifier.send_test_push()[0], 200)
        self.assertIn(b"Test notification", self.sent[-1])

        # Arka arkaya basılırsa beklenir.
        self.assertEqual(self.notifier.send_test_push()[0], 429)

        self.clock.now += 60

        def fail(settings, body, headers):
            raise urllib.error.HTTPError(NTFY.url, 404, "Not Found", {}, None)

        self.notifier.channels["phone"].sender = fail

        with self.assertLogs("netwatch.notifier", "WARNING"):
            status, result = self.notifier.send_test_push()

        self.assertEqual(status, 502)
        self.assertIn("not found", result["error"])

        self.assertEqual(AlertNotifier().send_test_push()[0], 400)


class PushApiTests(unittest.TestCase):
    def make_client(self, **config_options):
        from app import get_services
        from tests.support import create_test_app

        app = create_test_app(self, **config_options)
        self.services = get_services(app)
        return app.test_client()

    def test_test_notification_from_the_settings_page(self):
        client = self.make_client(push=NTFY)
        sent = []
        self.services.notifier.channels["phone"].sender = lambda *args: sent.append(
            args
        )

        response = client.post("/api/notifications/test-push", json={})

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["service"], "ntfy")
        self.assertEqual(len(sent), 1)
        self.assertNotIn(
            SECRET_TOPIC, client.get("/api/notifications").get_data(as_text=True)
        )

    def test_only_from_the_netwatch_page(self):
        client = self.make_client(push=NTFY)
        self.services.notifier.channels["phone"].sender = lambda *args: self.fail(
            "must not send"
        )

        self.assertEqual(
            client.post(
                "/api/notifications/test-push",
                json={},
                headers={"Origin": "https://evil.example"},
            ).status_code,
            403,
        )
        self.assertEqual(
            client.post("/api/notifications/test-push", data="x").status_code, 415
        )

    def test_without_settings(self):
        client = self.make_client()

        self.assertFalse(client.get("/api/notifications").get_json()["push_enabled"])
        self.assertEqual(
            client.post("/api/notifications/test-push", json={}).status_code, 400
        )


if __name__ == "__main__":
    unittest.main()
