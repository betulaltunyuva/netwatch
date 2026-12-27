import unittest
from typing import Any

from channels import TEST_INTERVAL_SECONDS, Channel
from mailer import EmailSettings
from notifier import AlertNotifier
from tests.test_notifier import FakeClock


class RecordingChannel(Channel):
    """Yeni bir kanal: yalnızca mesajı oluşturan ve gönderen metotlar."""

    name = "recording"
    noun = "recording"
    test_noun = "test recording"
    interval = 30

    def __init__(self, clock):
        super().__init__(clock)
        self.sent = []
        self.fail = False

    @property
    def target(self) -> str:
        return "recorder.test"

    def describe(self) -> dict[str, Any]:
        return {"target": self.target}

    def build_alerts(self, alerts):
        return ("alerts", len(alerts))

    def build_test(self):
        return ("test", 0)

    def build_summary(self, title, text, data):
        return ("summary", title)

    def send(self, message) -> None:
        if self.fail:
            raise ConnectionRefusedError("secret-detail")

        self.sent.append(message)

    def explain(self, error: Exception) -> str:
        return "Recorder is not answering."

    def test_result(self) -> dict[str, Any]:
        return {"target": self.target}


def alert():
    return {"severity": "CRITICAL", "alert_type": "SYN_FLOOD"}


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.clock = FakeClock()
        self.channel = RecordingChannel(self.clock)

    def flush(self):
        self.channel.flush()

        if self.channel.thread is not None:
            self.channel.thread.join(5)

    def test_first_alert_at_once_then_batched_by_interval(self):
        self.channel.queue([alert()])

        with self.assertLogs("netwatch.notifier", "INFO"):
            self.flush()

        self.channel.queue([alert(), alert()])
        self.clock.now += 10
        self.flush()

        self.assertEqual(self.channel.sent, [("alerts", 1)])

        self.clock.now += 30

        with self.assertLogs("netwatch.notifier", "INFO"):
            self.flush()

        self.assertEqual(self.channel.sent, [("alerts", 1), ("alerts", 2)])
        self.assertEqual(self.channel.pending, [])

    def test_failure_is_logged_with_the_server_only(self):
        self.channel.fail = True
        self.channel.queue([alert()])

        with self.assertLogs("netwatch.notifier", "WARNING") as logs:
            self.flush()

        self.assertIn("recorder.test", logs.output[0])
        self.assertIn("ConnectionRefusedError", logs.output[0])
        self.assertNotIn("secret-detail", logs.output[0])

    def test_test_message_is_limited_and_explains_failures(self):
        with self.assertLogs("netwatch.notifier", "INFO"):
            self.assertEqual(
                self.channel.send_test(),
                (200, {"sent": True, "target": "recorder.test"}),
            )

        status, result = self.channel.send_test()

        self.assertEqual(status, 429)
        self.assertIn("another test recording", result["error"])

        self.clock.now += TEST_INTERVAL_SECONDS
        self.channel.fail = True

        with self.assertLogs("netwatch.notifier", "WARNING"):
            self.assertEqual(
                self.channel.send_test(),
                (502, {"sent": False, "error": "Recorder is not answering."}),
            )


class SummaryChannelTests(unittest.TestCase):
    def test_summary_is_off_when_the_only_channel_is_misconfigured(self):
        # Hatalı e-posta ayarı kapatılır; özetin gideceği kanal kalmaz.
        broken = EmailSettings(
            host="smtp.example.com",
            recipients=("me@example.com",),
            security="none",
            password="app-password",
        )

        with self.assertLogs("netwatch.notifier", "WARNING") as logs:
            notifier = AlertNotifier(email=broken, summary_time="08:00")

        status = notifier.describe()

        self.assertFalse(status["email_enabled"])
        self.assertFalse(status["summary_enabled"])
        self.assertIn("email or phone", status["summary_problem"])
        self.assertNotIn("app-password", " ".join(logs.output))


if __name__ == "__main__":
    unittest.main()
