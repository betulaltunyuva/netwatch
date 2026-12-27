"""
Önemli uyarılar için bildirimler.

AlertNotifier her saniye veritabanındaki yeni uyarılara bakar.
Seçilen önem düzeyindeki (varsayılan: CRITICAL) yeni uyarılar

- canlı panele gönderilir; tarayıcı izin verdiyse masaüstü
  bildirimi olarak gösterilir,
- ayarlı her kanala (channels.py: e-posta, telefon) iletilir.

Susturulan uyarılar (snooze_manager.py) bildirilmez. Günlük özet
(summary.py) de buradan, ayarlanan saatte aynı kanallarla
gönderilir.

Uyarılar veritabanından okunduğu için paket yakalama ayrı
süreçte de çalışsa aynı şekilde çalışır. E-posta ve telefon
bildirimi NetWatch'ın bilgisayar dışına veri gönderen iki
özelliğidir ve varsayılan olarak kapalıdır.
"""

import sqlite3
import threading
from collections.abc import Callable
from datetime import datetime
from time import monotonic
from typing import Any

from channels import (
    TEST_INTERVAL_SECONDS,
    Channel,
    EmailChannel,
    EmailSender,
    PushChannel,
    PushSender,
)
from database import get_connection
from logger import get_logger
from mailer import EmailSettings, send_email
from push import PushSettings, send_push
from snooze_manager import split_snoozed
from summary import (
    collect_summary,
    format_summary,
    parse_summary_time,
    read_last_sent,
    save_last_sent,
)

logger = get_logger(__name__)

SEVERITY_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

DEFAULT_SEVERITY = "CRITICAL"

# Kanal kapalıyken günlükte ve Ayarlar sayfasında gösterilenler.
CHANNEL_LABELS = {"email": "Email alerts", "phone": "Phone notifications"}

NOT_SET_UP = {
    "email": "Email is not set up. Set NETWATCH_SMTP_HOST and NETWATCH_EMAIL_TO.",
    "phone": "Phone notifications are not set up. Set NETWATCH_PUSH_URL.",
}


def normalize_severity(value: Any) -> str:
    """Geçersiz önem düzeyi yerine varsayılanı kullanır."""

    text = str(value or "").strip().upper()

    return text if text in SEVERITY_ORDER else DEFAULT_SEVERITY


def severities_from(minimum: str) -> list[str]:
    """Verilen düzey ve üstündeki düzeyler (HIGH -> HIGH, CRITICAL)."""

    return list(SEVERITY_ORDER[SEVERITY_ORDER.index(normalize_severity(minimum)) :])


class AlertNotifier:
    """Yeni önemli uyarıları panele ve ayarlı kanallara iletir."""

    def __init__(
        self,
        minimum_severity: str = DEFAULT_SEVERITY,
        email: EmailSettings | None = None,
        sender: EmailSender = send_email,
        clock: Callable[[], float] = monotonic,
        push: PushSettings | None = None,
        push_sender: PushSender = send_push,
        summary_time: str | None = None,
        now: Callable[[], datetime] = datetime.now,
    ) -> None:
        self.clock = clock
        self.now = now
        self.sender = sender
        self.push_sender = push_sender

        # None: henüz bakılmadı. İlk bakışta mevcut uyarılar
        # atlanır; yalnızca NetWatch açıldıktan sonrakiler bildirilir.
        self.last_alert_id: int | None = None

        self.channels: dict[str, Channel] = {}
        # Ayarlıydı ama hatalı olduğu için kapatılan kanalların nedeni.
        self.problems: dict[str, str] = {}

        self.summary_sent_day: str | None = None
        self.summary_thread: threading.Thread | None = None
        self.last_test_summary_time: float | None = None

        self.configure(minimum_severity, email, push, summary_time)

    def configure(
        self,
        minimum_severity: str = DEFAULT_SEVERITY,
        email: EmailSettings | None = None,
        push: PushSettings | None = None,
        summary_time: str | None = None,
    ) -> None:
        """
        Ayarları uygular. Ayarlar sayfasından kaydedilince yeniden
        başlatmadan çağrılır; bekleyen uyarılar ve sıklık sınırları
        aynı adlı yeni kanala aktarılır, kaydetmek sınırı sıfırlamaz.
        """

        channels: dict[str, Channel] = {}
        problems: dict[str, str] = {}

        candidates: list[tuple[str, str | None, Channel]] = []

        if email is not None:
            candidates.append(
                ("email", email.check(), EmailChannel(email, self.sender, self.clock))
            )

        if push is not None:
            candidates.append(
                ("phone", push.check(), PushChannel(push, self.push_sender, self.clock))
            )

        for name, problem, channel in candidates:
            if problem:
                logger.warning("%s are off: %s", CHANNEL_LABELS[name], problem)
                problems[name] = problem
                continue

            old = self.channels.get(name)

            if old is not None:
                channel.pending = old.pending
                channel.last_sent = old.last_sent
                channel.last_test = old.last_test
                channel.thread = old.thread

            channels[name] = channel

        # Günlük özet: (saat, dakika) veya None. Kanallar önce
        # doğrulanır; hatalı ayarlı bir kanal özete sayılmaz.
        summary_at: tuple[int, int] | None = None
        summary_problem: str | None = None

        if summary_time:
            summary_at = parse_summary_time(summary_time)

            if summary_at is None:
                summary_problem = (
                    "The daily summary time must be a time of day such as 08:00."
                )

            elif not channels:
                summary_at = None
                summary_problem = (
                    "The daily summary needs email or phone notifications; "
                    "set them up first."
                )

            if summary_problem:
                logger.warning("The daily summary is off: %s", summary_problem)

        # Canlı döngü aynı anda okuyabilir; her değer tek atamayla değişir.
        self.severities = severities_from(minimum_severity)
        self.channels = channels
        self.problems = problems
        self.summary_at = summary_at
        self.summary_problem = summary_problem

    @property
    def email(self) -> EmailSettings | None:
        channel = self.channels.get("email")
        return channel.settings if isinstance(channel, EmailChannel) else None

    @property
    def push(self) -> PushSettings | None:
        channel = self.channels.get("phone")
        return channel.settings if isinstance(channel, PushChannel) else None

    @property
    def minimum_severity(self) -> str:
        return self.severities[0]

    def describe(self) -> dict[str, Any]:
        """Ayarlar sayfası için bildirim durumu (parola olmadan)."""

        email = self.channels.get("email")
        phone = self.channels.get("phone")

        return {
            "minimum_severity": self.minimum_severity,
            "email_enabled": email is not None,
            "email_problem": self.problems.get("email"),
            "email": email.describe() if email else None,
            "push_enabled": phone is not None,
            "push_problem": self.problems.get("phone"),
            "push": phone.describe() if phone else None,
            "summary_enabled": self.summary_at is not None,
            "summary_time": None
            if self.summary_at is None
            else f"{self.summary_at[0]:02d}:{self.summary_at[1]:02d}",
            "summary_channels": list(self.channels) if self.summary_at else [],
            "summary_problem": self.summary_problem,
        }

    def send_test(self, name: str) -> tuple[int, dict[str, Any]]:
        """Kanalın test mesajını gönderir; (HTTP durumu, yanıt) döndürür."""

        channel = self.channels.get(name)

        if channel is None:
            return 400, {
                "sent": False,
                "error": self.problems.get(name) or NOT_SET_UP[name],
            }

        return channel.send_test()

    def send_test_email(self) -> tuple[int, dict[str, Any]]:
        return self.send_test("email")

    def send_test_push(self) -> tuple[int, dict[str, Any]]:
        return self.send_test("phone")

    def fetch_new_alerts(self) -> list[dict[str, Any]]:
        """Son bakıştan bu yana eklenen, seçilen düzeydeki uyarılar."""

        with get_connection() as connection:
            if self.last_alert_id is None:
                row = connection.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM alerts"
                ).fetchone()
                self.last_alert_id = int(row[0])

                return []

            # Önce en son numara okunur; iki sorgu arasında gelen
            # uyarı bir sonraki bakışa kalır, atlanmaz.
            latest = int(
                connection.execute(
                    "SELECT COALESCE(MAX(id), 0) FROM alerts"
                ).fetchone()[0]
            )

            # Susturulan uyarılar her düzeyde "görüldü" sayılacağı
            # için bütün düzeyler okunur; düzey aşağıda süzülür.
            rows = connection.execute(
                """
                SELECT id, alert_type, severity, message, source_ip, created_at
                FROM alerts
                WHERE id > ? AND id <= ?
                ORDER BY id
                LIMIT 2000
                """,
                [self.last_alert_id, latest],
            ).fetchall()

        # Okunamayan (sınırı aşan) uyarılar da geçilmiş sayılır;
        # saldırı sırasında bildirim kuyruğu sonsuz büyümez.
        self.last_alert_id = latest

        shown, snoozed = split_snoozed(dict(row) for row in rows)

        if snoozed:
            logger.info("%s snoozed alert(s) were not reported", len(snoozed))

        return [alert for alert in shown if alert["severity"] in self.severities][:500]

    def check(self) -> list[dict[str, Any]]:
        """
        Yeni uyarıları döndürür (panele gönderilmek üzere), kanallara
        iletir ve saati geldiyse günlük özeti gönderir.
        """

        alerts = self.fetch_new_alerts()

        for channel in self.channels.values():
            channel.queue(alerts)
            channel.flush()

        self.check_summary()

        return alerts

    def send_summary(self, now: datetime) -> dict[str, str | None]:
        """
        Özeti ayarlı kanallara gönderir; {kanal: hata metni veya None}
        döndürür.
        """

        data = collect_summary(now)
        title, text = format_summary(data)

        return {
            name: channel.deliver(
                channel.build_summary(title, text, data), f"Summary {channel.noun}"
            )
            for name, channel in self.channels.items()
        }

    def check_summary(self) -> None:
        """
        Saati geldiyse ve bugün henüz gönderilmediyse özeti arka
        planda gönderir. NetWatch o saatte kapalıysa özet aynı gün
        açıldığında gider.
        """

        if self.summary_at is None:
            return

        now = self.now()
        hour, minute = self.summary_at

        if (now.hour, now.minute) < (hour, minute):
            return

        today = now.date().isoformat()

        if self.summary_sent_day == today:
            return

        # Yeniden başlatmadan önce gönderildiyse tekrar gönderilmez.
        self.summary_sent_day = today

        if read_last_sent() == today:
            return

        # Gönderim başarısız olsa da gün kaydedilir; özet her
        # saniye yeniden denenip sunucuyu yormaz.
        save_last_sent(today)

        self.summary_thread = threading.Thread(
            target=self.deliver_summary,
            args=(now,),
            name="netwatch-summary",
            daemon=True,
        )
        self.summary_thread.start()

    def deliver_summary(self, now: datetime) -> None:
        try:
            results = self.send_summary(now)

        except sqlite3.Error:
            logger.exception("The daily summary could not be prepared")
            return

        sent = [channel for channel, error in results.items() if error is None]

        if sent:
            logger.info("Daily summary sent by %s", " and ".join(sent))

    def send_test_summary(self) -> tuple[int, dict[str, Any]]:
        """Özeti hemen gönderir (ayarlar sayfasındaki düğme)."""

        if self.summary_at is None:
            return 400, {
                "sent": False,
                "error": self.summary_problem
                or "The daily summary is off. Set NETWATCH_SUMMARY_TIME, for example 08:00.",
            }

        now = self.clock()

        if (
            self.last_test_summary_time is not None
            and now - self.last_test_summary_time < TEST_INTERVAL_SECONDS
        ):
            return 429, {
                "sent": False,
                "error": "Please wait a few seconds before sending another summary.",
            }

        self.last_test_summary_time = now

        results = self.send_summary(self.now())
        errors = [error for error in results.values() if error]

        if errors:
            return 502, {"sent": False, "error": " ".join(errors)}

        logger.info("Summary sent from the Settings page")

        return 200, {"sent": True, "channels": list(results)}
