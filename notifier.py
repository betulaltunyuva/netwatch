"""
Önemli uyarılar için bildirimler.

AlertNotifier her saniye veritabanındaki yeni uyarılara bakar.
Seçilen önem düzeyindeki (varsayılan: CRITICAL) yeni uyarılar

- canlı panele gönderilir; tarayıcı izin verdiyse masaüstü
  bildirimi olarak gösterilir,
- e-posta ayarlıysa e-postayla gönderilir.

Uyarılar veritabanından okunduğu için paket yakalama ayrı
süreçte de çalışsa aynı şekilde çalışır. E-posta, NetWatch'ın
bilgisayar dışına veri gönderen tek özelliğidir ve varsayılan
olarak kapalıdır.
"""

import smtplib
import ssl
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from email.message import EmailMessage
from time import monotonic
from typing import Any

from database import get_connection
from logger import get_logger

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
    ) -> None:
        self.severities = severities_from(minimum_severity)
        self.email = email
        self.sender = sender
        self.clock = clock

        # None: henüz bakılmadı. İlk bakışta mevcut uyarılar
        # atlanır; yalnızca NetWatch açıldıktan sonrakiler bildirilir.
        self.last_alert_id: int | None = None

        self.pending_email: list[dict[str, Any]] = []
        self.last_email_time: float | None = None
        self.email_thread: threading.Thread | None = None

        if email is not None:
            problem = email.check()

            if problem:
                logger.warning("Email alerts are off: %s", problem)
                self.email = None

    @property
    def minimum_severity(self) -> str:
        return self.severities[0]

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

            placeholders = ", ".join("?" for _ in self.severities)

            rows = connection.execute(
                f"""
                SELECT id, alert_type, severity, message, source_ip, created_at
                FROM alerts
                WHERE id > ? AND id <= ? AND severity IN ({placeholders})
                ORDER BY id
                LIMIT 500
                """,
                [self.last_alert_id, latest, *self.severities],
            ).fetchall()

        # Seçilmeyen düzeydeki uyarılar da geçilmiş sayılır.
        self.last_alert_id = latest

        return [dict(row) for row in rows]

    def check(self) -> list[dict[str, Any]]:
        """
        Yeni uyarıları döndürür (panele gönderilmek üzere) ve
        e-posta zamanı geldiyse arka planda e-posta gönderir.
        """

        alerts = self.fetch_new_alerts()

        if self.email is not None:
            self.pending_email.extend(alerts)
            self.send_pending_email()

        return alerts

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
