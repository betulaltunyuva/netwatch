"""
Önemli uyarılar için bildirimler.

AlertNotifier her saniye veritabanındaki yeni uyarılara bakar.
Seçilen önem düzeyindeki (varsayılan: CRITICAL) yeni uyarılar

- canlı panele gönderilir; tarayıcı izin verdiyse masaüstü
  bildirimi olarak gösterilir,
- e-posta ayarlıysa e-postayla gönderilir,
- telefon bildirimi ayarlıysa (ntfy, Discord, Slack) push.py
  ile gönderilir.

Günlük özet (summary.py) de buradan, ayarlanan saatte aynı
kanallarla gönderilir.

Uyarılar veritabanından okunduğu için paket yakalama ayrı
süreçte de çalışsa aynı şekilde çalışır. E-posta, NetWatch'ın
bilgisayar dışına veri gönderen iki özelliğidir ve varsayılan
olarak kapalıdır.
"""

import smtplib
import sqlite3
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from email.message import EmailMessage
from time import monotonic
from typing import Any

from database import get_connection
from logger import get_logger
from push import (
    PushSettings,
    build_message,
    build_push,
    build_test_push,
    describe_push_error,
    send_push,
)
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

# Saldırı sırasında posta kutusu dolmasın diye en fazla
# dakikada bir e-posta gönderilir; arada gelen uyarılar
# bir sonraki e-postada toplanır.
EMAIL_INTERVAL_SECONDS = 60

# Bir e-postada listelenen en fazla uyarı.
MAX_ALERTS_PER_EMAIL = 50

SMTP_SECURITY_MODES = ("starttls", "ssl", "none")

SMTP_TIMEOUT_SECONDS = 15

# Ayarlar sayfasındaki test e-postası en fazla bu sıklıkta gönderilir.
TEST_EMAIL_INTERVAL_SECONDS = 10

# Telefon bildirimi: ilk uyarı hemen gider; saldırı sürerken
# telefon sürekli çalmasın diye sonrakiler 30 saniyede bir
# toplu gönderilir.
PUSH_INTERVAL_SECONDS = 30

PushSender = Callable[[PushSettings, bytes, dict[str, str]], None]


def normalize_severity(value: Any) -> str:
    """Geçersiz önem düzeyi yerine varsayılanı kullanır."""

    text = str(value or "").strip().upper()

    return text if text in SEVERITY_ORDER else DEFAULT_SEVERITY


def severities_from(minimum: str) -> list[str]:
    """Verilen düzey ve üstündeki düzeyler (HIGH -> HIGH, CRITICAL)."""

    return list(SEVERITY_ORDER[SEVERITY_ORDER.index(normalize_severity(minimum)) :])


@dataclass(frozen=True)
class EmailSettings:
    """SMTP sunucusu ve alıcılar."""

    host: str
    recipients: tuple[str, ...]
    port: int = 587
    security: str = "starttls"
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    sender: str | None = None

    @property
    def from_address(self) -> str:
        return self.sender or self.username or self.recipients[0]

    def check(self) -> str | None:
        """Ayar hatasını açıklayan metin; sorun yoksa None."""

        if self.security not in SMTP_SECURITY_MODES:
            return "NETWATCH_SMTP_SECURITY must be starttls, ssl or none."

        if self.security == "none" and (self.username or self.password):
            return (
                "A password is never sent over an unencrypted connection; "
                "use NETWATCH_SMTP_SECURITY=starttls or ssl."
            )

        return None


def build_email(settings: EmailSettings, alerts: list[dict[str, Any]]) -> EmailMessage:
    """Uyarıları listeleyen düz metin e-posta oluşturur."""

    shown = alerts[:MAX_ALERTS_PER_EMAIL]
    first = shown[0]

    if len(alerts) == 1:
        subject = f"NetWatch {first['severity']} alert: {first['alert_type']}"
    else:
        subject = f"NetWatch: {len(alerts)} new alerts"

    lines = []

    for alert in shown:
        lines.append(
            f"[{alert['severity']}] {alert['alert_type']} at {alert['created_at']}"
            + (f" from {alert['source_ip']}" if alert["source_ip"] else "")
        )
        lines.append(f"    {alert['message']}")
        lines.append("")

    if len(alerts) > len(shown):
        lines.append(f"... and {len(alerts) - len(shown)} more. See the Alerts page.")
        lines.append("")

    lines.append(
        "Sent by NetWatch. Open the dashboard on the computer running it "
        "(http://127.0.0.1) for details."
    )

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = settings.from_address
    message["To"] = ", ".join(settings.recipients)
    message.set_content("\n".join(lines))

    return message


def build_test_email(settings: EmailSettings) -> EmailMessage:
    """Ayarların çalıştığını gösteren kısa bir e-posta."""

    message = EmailMessage()
    message["Subject"] = "NetWatch test email"
    message["From"] = settings.from_address
    message["To"] = ", ".join(settings.recipients)
    message.set_content(
        "This is a test email from NetWatch.\n\n"
        "Email alerts work: new alerts of the chosen severity will be sent "
        "to this address, at most one email per minute."
    )

    return message


def build_summary_email(settings: EmailSettings, title: str, text: str) -> EmailMessage:
    """Günlük özet e-postası."""

    message = EmailMessage()
    message["Subject"] = title
    message["From"] = settings.from_address
    message["To"] = ", ".join(settings.recipients)
    message.set_content(
        text + "\n\nSent by NetWatch once a day. Open the dashboard on the computer "
        "running it (http://127.0.0.1) for details."
    )

    return message


def describe_email_error(settings: EmailSettings, error: Exception) -> str:
    """
    Gönderim hatasını kullanıcının anlayacağı bir cümleye çevirir.
    Sunucunun yanıtı ve parola yazılmaz.
    """

    server = f"{settings.host}:{settings.port}"

    if isinstance(error, smtplib.SMTPAuthenticationError):
        return (
            "The server rejected the user name or password. For Gmail and "
            "Outlook, use an app password instead of the account password."
        )

    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "The server refused the recipient address."

    if isinstance(error, smtplib.SMTPSenderRefused):
        return "The server refused the sender address (NETWATCH_EMAIL_FROM)."

    if isinstance(error, smtplib.SMTPNotSupportedError):
        return (
            f"{server} does not support this security mode; "
            "check NETWATCH_SMTP_SECURITY and NETWATCH_SMTP_PORT."
        )

    if isinstance(error, ssl.SSLError):
        return (
            f"The secure connection to {server} failed. Check that "
            "NETWATCH_SMTP_SECURITY matches the port (starttls: 587, ssl: 465)."
        )

    if isinstance(error, smtplib.SMTPException):
        return f"The server did not accept the email ({type(error).__name__})."

    return f"Could not connect to {server}. Check the server name, port and network."


def send_email(settings: EmailSettings, message: EmailMessage) -> None:
    """E-postayı SMTP ile gönderir; şifreli bağlantı doğrulanır."""

    context = ssl.create_default_context()

    if settings.security == "ssl":
        client: smtplib.SMTP = smtplib.SMTP_SSL(
            settings.host,
            settings.port,
            timeout=SMTP_TIMEOUT_SECONDS,
            context=context,
        )
    else:
        client = smtplib.SMTP(
            settings.host, settings.port, timeout=SMTP_TIMEOUT_SECONDS
        )

    with client:
        if settings.security == "starttls":
            client.starttls(context=context)

        if settings.username and settings.password:
            client.login(settings.username, settings.password)

        client.send_message(message)


class AlertNotifier:
    """Yeni önemli uyarıları panele ve e-postaya iletir."""

    def __init__(
        self,
        minimum_severity: str = DEFAULT_SEVERITY,
        email: EmailSettings | None = None,
        sender: Callable[[EmailSettings, EmailMessage], None] = send_email,
        clock: Callable[[], float] = monotonic,
        push: PushSettings | None = None,
        push_sender: PushSender = send_push,
        summary_time: str | None = None,
        now: Callable[[], datetime] = datetime.now,
    ) -> None:
        self.severities = severities_from(minimum_severity)
        self.email = email
        self.sender = sender
        self.clock = clock
        self.push = push
        self.push_sender = push_sender
        self.now = now

        # None: henüz bakılmadı. İlk bakışta mevcut uyarılar
        # atlanır; yalnızca NetWatch açıldıktan sonrakiler bildirilir.
        self.last_alert_id: int | None = None

        self.pending_email: list[dict[str, Any]] = []
        self.last_email_time: float | None = None
        self.email_thread: threading.Thread | None = None
        self.last_test_time: float | None = None

        # E-posta ayarlıydı ama hatalı olduğu için kapatıldıysa nedeni.
        self.email_problem: str | None = None

        self.pending_push: list[dict[str, Any]] = []
        self.last_push_time: float | None = None
        self.push_thread: threading.Thread | None = None
        self.last_test_push_time: float | None = None
        self.push_problem: str | None = None

        if push is not None:
            problem = push.check()

            if problem:
                logger.warning("Phone notifications are off: %s", problem)
                self.push = None
                self.push_problem = problem

        # Günlük özet: (saat, dakika) veya None.
        self.summary_at: tuple[int, int] | None = None
        self.summary_problem: str | None = None
        self.summary_sent_day: str | None = None
        self.summary_thread: threading.Thread | None = None
        self.last_test_summary_time: float | None = None

        if summary_time:
            self.summary_at = parse_summary_time(summary_time)

            if self.summary_at is None:
                self.summary_problem = (
                    "NETWATCH_SUMMARY_TIME must be a time of day such as 08:00."
                )

            elif self.email is None and self.push is None:
                self.summary_at = None
                self.summary_problem = (
                    "The daily summary needs email or phone notifications; "
                    "set them up first."
                )

            if self.summary_problem:
                logger.warning("The daily summary is off: %s", self.summary_problem)

        if email is not None:
            problem = email.check()

            if problem:
                logger.warning("Email alerts are off: %s", problem)
                self.email = None
                self.email_problem = problem

    @property
    def minimum_severity(self) -> str:
        return self.severities[0]

    def describe(self) -> dict[str, Any]:
        """Ayarlar sayfası için bildirim durumu (parola olmadan)."""

        email = self.email

        return {
            "minimum_severity": self.minimum_severity,
            "email_enabled": email is not None,
            "email_problem": self.email_problem,
            "email": None
            if email is None
            else {
                "server": f"{email.host}:{email.port}",
                "security": email.security,
                "sender": email.from_address,
                "recipients": list(email.recipients),
                "signs_in": bool(email.username and email.password),
            },
            "push_enabled": self.push is not None,
            "push_problem": self.push_problem,
            # Adresin yolu gizli anahtar içerebilir; yalnızca sunucu gösterilir.
            "push": None
            if self.push is None
            else {"service": self.push.service, "host": self.push.host},
            "summary_enabled": self.summary_at is not None,
            "summary_time": None
            if self.summary_at is None
            else f"{self.summary_at[0]:02d}:{self.summary_at[1]:02d}",
            "summary_channels": self.summary_channels(),
            "summary_problem": self.summary_problem,
        }

    def summary_channels(self) -> list[str]:
        channels = []

        if self.email is not None:
            channels.append("email")

        if self.push is not None:
            channels.append("phone")

        return channels if self.summary_at is not None else []

    def send_summary(self, now: datetime) -> dict[str, str | None]:
        """
        Özeti ayarlı kanallara gönderir; {kanal: hata metni veya None}
        döndürür. Sunucu adresi ve parola günlüğe yazılmaz.
        """

        data = collect_summary(now)
        title, text = format_summary(data)
        results: dict[str, str | None] = {}

        if self.email is not None:
            try:
                self.sender(self.email, build_summary_email(self.email, title, text))
                results["email"] = None

            except (OSError, smtplib.SMTPException) as error:
                logger.warning(
                    "Daily summary email could not be sent to %s:%s (%s)",
                    self.email.host,
                    self.email.port,
                    type(error).__name__,
                )
                results["email"] = describe_email_error(self.email, error)

        if self.push is not None:
            try:
                self.push_sender(
                    self.push,
                    *build_message(
                        self.push,
                        title,
                        text,
                        tags="bar_chart",
                        extra={"summary": data},
                    ),
                )
                results["phone"] = None

            except OSError as error:
                logger.warning(
                    "Daily summary notification could not be sent to %s (%s)",
                    self.push.host,
                    type(error).__name__,
                )
                results["phone"] = describe_push_error(self.push, error)

        return results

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
            and now - self.last_test_summary_time < TEST_EMAIL_INTERVAL_SECONDS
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

    def send_test_email(self) -> tuple[int, dict[str, Any]]:
        """
        Test e-postasını hemen gönderir ve (HTTP durumu, yanıt)
        döndürür; kullanıcı sonucu sayfada görür.
        """

        if self.email is None:
            return 400, {
                "sent": False,
                "error": self.email_problem
                or "Email is not set up. Set NETWATCH_SMTP_HOST and NETWATCH_EMAIL_TO.",
            }

        now = self.clock()

        if (
            self.last_test_time is not None
            and now - self.last_test_time < TEST_EMAIL_INTERVAL_SECONDS
        ):
            return 429, {
                "sent": False,
                "error": "Please wait a few seconds before sending another test email.",
            }

        self.last_test_time = now

        try:
            self.sender(self.email, build_test_email(self.email))

        except (OSError, smtplib.SMTPException) as error:
            logger.warning(
                "Test email could not be sent to %s:%s (%s)",
                self.email.host,
                self.email.port,
                type(error).__name__,
            )
            return 502, {
                "sent": False,
                "error": describe_email_error(self.email, error),
            }

        logger.info("Test email sent")

        return 200, {"sent": True, "recipients": list(self.email.recipients)}

    def send_test_push(self) -> tuple[int, dict[str, Any]]:
        """Test bildirimini hemen gönderir ve (HTTP durumu, yanıt) döndürür."""

        if self.push is None:
            return 400, {
                "sent": False,
                "error": self.push_problem
                or "Phone notifications are not set up. Set NETWATCH_PUSH_URL.",
            }

        now = self.clock()

        if (
            self.last_test_push_time is not None
            and now - self.last_test_push_time < TEST_EMAIL_INTERVAL_SECONDS
        ):
            return 429, {
                "sent": False,
                "error": "Please wait a few seconds before sending another test notification.",
            }

        self.last_test_push_time = now

        try:
            self.push_sender(self.push, *build_test_push(self.push))

        except OSError as error:
            # URLError ve HTTPError da OSError'dır. Adres günlüğe yazılmaz.
            logger.warning(
                "Test notification could not be sent to %s (%s)",
                self.push.host,
                type(error).__name__,
            )
            return 502, {"sent": False, "error": describe_push_error(self.push, error)}

        logger.info("Test notification sent")

        return 200, {"sent": True, "service": self.push.service}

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
        Yeni uyarıları döndürür (panele gönderilmek üzere) ve
        e-posta zamanı geldiyse arka planda e-posta gönderir.
        """

        alerts = self.fetch_new_alerts()

        if self.email is not None:
            self.pending_email.extend(alerts)
            self.send_pending_email()

        if self.push is not None:
            self.pending_push.extend(alerts)
            self.send_pending_push()

        self.check_summary()

        return alerts

    def send_pending_push(self) -> None:
        """Bekleyen uyarıları en fazla 30 saniyede bir telefona gönderir."""

        if not self.pending_push or self.push is None:
            return

        if self.push_thread is not None and self.push_thread.is_alive():
            return

        now = self.clock()

        if (
            self.last_push_time is not None
            and now - self.last_push_time < PUSH_INTERVAL_SECONDS
        ):
            return

        alerts, self.pending_push = self.pending_push, []
        self.last_push_time = now

        body, headers = build_push(self.push, alerts)

        self.push_thread = threading.Thread(
            target=self.deliver_push,
            args=(self.push, body, headers, len(alerts)),
            name="netwatch-push",
            daemon=True,
        )
        self.push_thread.start()

    def deliver_push(
        self,
        settings: PushSettings,
        body: bytes,
        headers: dict[str, str],
        count: int,
    ) -> None:
        try:
            self.push_sender(settings, body, headers)

        except OSError as error:
            logger.warning(
                "Phone notification could not be sent to %s (%s)",
                settings.host,
                type(error).__name__,
            )
            return

        logger.info("Phone notification sent for %s alert(s)", count)

    def send_pending_email(self) -> None:
        """Bekleyen uyarıları en fazla dakikada bir e-postayla gönderir."""

        if not self.pending_email or self.email is None:
            return

        if self.email_thread is not None and self.email_thread.is_alive():
            return

        now = self.clock()

        if (
            self.last_email_time is not None
            and now - self.last_email_time < EMAIL_INTERVAL_SECONDS
        ):
            return

        alerts, self.pending_email = self.pending_email, []
        self.last_email_time = now

        message = build_email(self.email, alerts)

        # SMTP birkaç saniye sürebilir; canlı güncellemeler beklemesin.
        self.email_thread = threading.Thread(
            target=self.deliver,
            args=(self.email, message, len(alerts)),
            name="netwatch-email",
            daemon=True,
        )
        self.email_thread.start()

    def deliver(
        self, settings: EmailSettings, message: EmailMessage, count: int
    ) -> None:
        try:
            self.sender(settings, message)

        except (OSError, smtplib.SMTPException) as error:
            # Parola veya sunucu yanıtının tamamı günlüğe yazılmaz.
            logger.warning(
                "Email alert could not be sent to %s:%s (%s)",
                settings.host,
                settings.port,
                type(error).__name__,
            )
            return

        logger.info("Email alert sent for %s alert(s)", count)
