"""
Ayarlar sayfasından değiştirilebilen bildirim ayarları.

Sayfadan ayarlananlar: en düşük önem düzeyi, e-posta sunucusu, port,
güvenlik, kullanıcı adı, gönderen, alıcılar ve günlük özet saati.
Sayfada kaydedilen ayarlar bu alanların hepsi için ortam
değişkenlerinin yerine geçer; "Use Environment Variables" düğmesi
kaydedilenleri siler.

Gizli bilgiler sayfadan ayarlanmaz ve veritabanına yazılmaz:

- E-posta parolası NETWATCH_SMTP_PASSWORD'de kalır ve yalnızca
  NETWATCH_SMTP_HOST'taki sunucuya gönderilir. Sayfadan sunucuyu
  değiştiren biri parolayı kendi sunucusuna yönlendiremez.
- Telefon bildirimi adresi gizli bir anahtar içerdiği için yalnızca
  NETWATCH_PUSH_URL ile ayarlanır.
"""

import re
from dataclasses import dataclass
from typing import Any

from config import NetWatchConfig
from database import get_connection
from mailer import SMTP_SECURITY_MODES, EmailSettings
from notifier import SEVERITY_ORDER, AlertNotifier
from summary import parse_summary_time

KEY_PREFIX = "notify."

FIELDS = (
    "minimum_severity",
    "email_host",
    "email_port",
    "email_security",
    "email_username",
    "email_sender",
    "email_recipients",
    "summary_time",
)

MAX_RECIPIENTS = 10

DEFAULT_PORTS = {"starttls": 587, "ssl": 465, "none": 25}

# Sunucu adı veya IPv4 adresi: harf, rakam, nokta ve tire.
HOST_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")

# Basit bir e-posta adresi denetimi. Virgül, boşluk, açılı ayraç ve
# satır sonu kabul edilmez; e-posta başlıklarına ek satır eklenemez.
ADDRESS_PATTERN = re.compile(r"^[^@\s,;<>()\[\]\"\\]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$")

CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class NotificationSettings:
    """Ortam değişkenleri ve sayfada kaydedilenlerden oluşan sonuç."""

    minimum_severity: str
    email: EmailSettings | None
    summary_time: str | None
    # "saved": sayfada kaydedildi, "environment": ortam değişkenleri.
    source: str
    # Sayfadaki formun değerleri (parola olmadan).
    form: dict[str, Any]
    # E-posta ayarlıysa ama parola kullanılamıyorsa nedeni.
    password_problem: str | None = None


def environment_form(config: NetWatchConfig) -> dict[str, Any]:
    """Ortam değişkenlerindeki ayarlar, form değerleri olarak."""

    email = config.email or config.email_draft

    return {
        "minimum_severity": config.notify_severity,
        "email_host": email.host if email else (config.smtp_host or ""),
        "email_port": email.port if email else DEFAULT_PORTS["starttls"],
        "email_security": email.security if email else "starttls",
        "email_username": (email.username or "") if email else "",
        "email_sender": (email.sender or "") if email else "",
        "email_recipients": list(email.recipients) if email else [],
        "summary_time": config.summary_time or "",
    }


def read_saved_form() -> dict[str, Any] | None:
    """Sayfada kaydedilen ayarlar; hiç kaydedilmediyse None."""

    with get_connection() as connection:
        rows = connection.execute(
            "SELECT setting_key, setting_value FROM settings WHERE setting_key LIKE ?",
            (KEY_PREFIX + "%",),
        ).fetchall()

    stored = {
        row["setting_key"][len(KEY_PREFIX) :]: row["setting_value"] for row in rows
    }

    if not stored:
        return None

    # Kaydedilirken doğrulandı; yine de bozuk bir değer varsayılana döner.
    form, _errors = validate_form({name: stored.get(name, "") for name in FIELDS})

    return form


def read_notification_settings(config: NetWatchConfig) -> NotificationSettings:
    """Geçerli bildirim ayarları: sayfada kaydedilenler, yoksa ortam değişkenleri."""

    saved = read_saved_form()
    form = saved if saved is not None else environment_form(config)

    email = None
    password_problem = None

    if form["email_host"] and form["email_recipients"]:
        password = config.smtp_password

        if password and not same_host(form["email_host"], config.smtp_host):
            password = None
            password_problem = (
                "The password in NETWATCH_SMTP_PASSWORD is only sent to the server "
                f"in NETWATCH_SMTP_HOST ({config.smtp_host or 'not set'}). "
                "To sign in to this server, set NETWATCH_SMTP_HOST to it."
            )

        email = EmailSettings(
            host=form["email_host"],
            recipients=tuple(form["email_recipients"]),
            port=form["email_port"],
            security=form["email_security"],
            username=form["email_username"] or None,
            password=password,
            sender=form["email_sender"] or None,
        )

    return NotificationSettings(
        minimum_severity=form["minimum_severity"],
        email=email,
        summary_time=form["summary_time"] or None,
        source="saved" if saved is not None else "environment",
        form=form,
        password_problem=password_problem,
    )


def same_host(first: str, second: str | None) -> bool:
    return second is not None and first.strip().lower() == second.strip().lower()


def apply_notification_settings(
    notifier: AlertNotifier, config: NetWatchConfig
) -> None:
    """Geçerli ayarları çalışan bildirimciye uygular (yeniden başlatmadan)."""

    settings = read_notification_settings(config)

    notifier.configure(
        minimum_severity=settings.minimum_severity,
        email=settings.email,
        push=config.push,
        summary_time=settings.summary_time,
    )


def describe_notification_settings(
    notifier: AlertNotifier, config: NetWatchConfig
) -> dict[str, Any]:
    """Ayarlar sayfası için durum ve form değerleri (gizli bilgiler olmadan)."""

    settings = read_notification_settings(config)

    return {
        **notifier.describe(),
        "form": settings.form,
        "source": settings.source,
        "password_set": config.smtp_password is not None,
        "password_host": config.smtp_host,
        "password_problem": settings.password_problem,
        "max_recipients": MAX_RECIPIENTS,
    }


def text_value(values: dict[str, Any], name: str) -> str | None:
    """Alanın metni; metin değilse None."""

    value = values.get(name, "")

    if value is None:
        return ""

    if isinstance(value, bool) or not isinstance(value, str | int):
        return None

    return str(value).strip()


def split_addresses(value: Any) -> list[str] | None:
    """Virgül veya satır sonuyla ayrılmış ya da liste olarak verilen adresler."""

    if isinstance(value, list):
        if not all(isinstance(item, str) for item in value):
            return None
        parts = value
    elif isinstance(value, str):
        parts = re.split(r"[,\n]", value)
    elif value is None:
        parts = []
    else:
        return None

    return [part.strip() for part in parts if part.strip()]


def is_address(value: str) -> bool:
    return len(value) <= 254 and ADDRESS_PATTERN.match(value) is not None


def validate_form(values: Any) -> tuple[dict[str, Any], dict[str, str]]:
    """Form değerlerini doğrular; (temiz değerler, {alan: hata}) döndürür."""

    if not isinstance(values, dict):
        return {}, {"form": "The request is not valid."}

    errors: dict[str, str] = {}
    form: dict[str, Any] = {}

    severity = (text_value(values, "minimum_severity") or "").upper()

    if severity not in SEVERITY_ORDER:
        errors["minimum_severity"] = "Choose LOW, MEDIUM, HIGH or CRITICAL."
        severity = "CRITICAL"

    form["minimum_severity"] = severity

    security = (text_value(values, "email_security") or "starttls").lower()

    if security not in SMTP_SECURITY_MODES:
        errors["email_security"] = "Choose starttls, ssl or none."
        security = "starttls"

    form["email_security"] = security

    host = text_value(values, "email_host")

    if host is None or (host and HOST_PATTERN.match(host) is None):
        errors["email_host"] = "Enter a server name such as smtp.example.com."
        host = ""

    form["email_host"] = host

    port_text = text_value(values, "email_port")
    port = DEFAULT_PORTS[security]

    if port_text:
        try:
            port = int(port_text)

        except ValueError:
            port = 0

        if not 1 <= port <= 65535:
            errors["email_port"] = "Enter a port from 1 to 65535."
            port = DEFAULT_PORTS[security]

    elif port_text is None:
        errors["email_port"] = "Enter a port from 1 to 65535."

    form["email_port"] = port

    username = text_value(values, "email_username")

    if username is None or len(username) > 254 or CONTROL_CHARACTERS.search(username):
        errors["email_username"] = "Enter a user name of at most 254 characters."
        username = ""

    form["email_username"] = username

    sender = text_value(values, "email_sender")

    if sender is None or (sender and not is_address(sender)):
        errors["email_sender"] = "Enter an email address such as netwatch@example.com."
        sender = ""

    form["email_sender"] = sender

    recipients = split_addresses(values.get("email_recipients"))

    if recipients is None:
        errors["email_recipients"] = "Enter email addresses, one per line."
        recipients = []

    elif len(recipients) > MAX_RECIPIENTS:
        errors["email_recipients"] = f"Enter at most {MAX_RECIPIENTS} addresses."

    else:
        wrong = [address for address in recipients if not is_address(address)]

        if wrong:
            errors["email_recipients"] = f"Not an email address: {wrong[0][:80]}"

    form["email_recipients"] = recipients if "email_recipients" not in errors else []

    if host and not recipients and "email_recipients" not in errors:
        errors["email_recipients"] = "Enter at least one address to send email to."

    if recipients and not host and "email_host" not in errors:
        errors["email_host"] = "Enter the email server."

    summary_time = text_value(values, "summary_time")
    parsed = parse_summary_time(summary_time) if summary_time else None

    if summary_time is None or (summary_time and parsed is None):
        errors["summary_time"] = "Enter a time of day such as 08:00."
        form["summary_time"] = ""
    else:
        form["summary_time"] = (
            "" if parsed is None else f"{parsed[0]:02d}:{parsed[1]:02d}"
        )

    return form, errors


def save_notification_form(values: Any) -> dict[str, str]:
    """Doğru değerleri kaydeder; hata varsa hiçbirini kaydetmez ve hataları döndürür."""

    form, errors = validate_form(values)

    if errors:
        return errors

    stored = {
        **form,
        "email_recipients": ",".join(form["email_recipients"]),
    }

    with get_connection() as connection:
        connection.executemany(
            """
            INSERT INTO settings (setting_key, setting_value)
            VALUES (?, ?)
            ON CONFLICT(setting_key)
            DO UPDATE SET setting_value = excluded.setting_value
            """,
            [(KEY_PREFIX + name, str(stored[name])) for name in FIELDS],
        )

    return {}


def reset_notification_form() -> None:
    """Sayfada kaydedilenleri siler; ortam değişkenleri yeniden geçerli olur."""

    with get_connection() as connection:
        connection.execute(
            "DELETE FROM settings WHERE setting_key LIKE ?", (KEY_PREFIX + "%",)
        )
