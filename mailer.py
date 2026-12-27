"""
E-posta: SMTP ayarları, uyarı, test ve günlük özet e-postaları.

Gönderim channels.py'deki EmailChannel üzerinden yapılır; bu modül
yalnızca e-postayı oluşturur ve gönderir. Bağlantı şifrelidir ve
sunucu sertifikası doğrulanır; parola şifresiz bağlantıda
gönderilmez.
"""

import smtplib
import ssl
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any

# Bir e-postada listelenen en fazla uyarı.
MAX_ALERTS_PER_EMAIL = 50

SMTP_SECURITY_MODES = ("starttls", "ssl", "none")

SMTP_TIMEOUT_SECONDS = 15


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
