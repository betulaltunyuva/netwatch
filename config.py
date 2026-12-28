import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mailer import EmailSettings
from notifier import DEFAULT_SEVERITY, normalize_severity
from push import PushSettings, detect_push_format

# NetWatch sürümü. pyproject.toml ve CHANGELOG.md ile aynı
# olmalıdır; tests/test_release.py bunu kontrol eder.
__version__ = "1.12.0"

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000


def read_port(raw_value: str | None) -> int:
    """Geçerli bir port numarası döndürür; değilse varsayılanı kullanır."""

    try:
        port = int(raw_value) if raw_value is not None else DEFAULT_PORT

    except ValueError:
        return DEFAULT_PORT

    if 1 <= port <= 65535:
        return port

    return DEFAULT_PORT


@dataclass(frozen=True)
class NetWatchConfig:
    """
    Uygulamanın bütün çalışma ayarları.

    Ortam değişkenleri yalnızca from_environment() içinde
    okunur. Testler kendi geçici klasörleriyle bir ayar
    nesnesi oluşturur; böylece gerçek veritabanına ve
    günlük dosyalarına dokunmaz.
    """

    data_dir: Path
    # None ise günlükler dosyaya yazılmaz.
    log_dir: Path | None = None
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32), repr=False)
    debug: bool = False
    # None ise Scapy varsayılan ağ arayüzünü kullanır.
    interface: str | None = None
    # Paket yakalama web sunucusundan ayrı bir süreçte çalışır.
    capture_process: bool = True
    # Verilirse sayfalar ve API yalnızca bu parolayla giriş
    # yapıldıktan sonra açılır (aynı bilgisayarı kullanan
    # başka kişilere karşı). None ise giriş istenmez.
    password: str | None = field(default=None, repr=False)
    # Bu düzey ve üstündeki yeni uyarılar bildirilir.
    notify_severity: str = DEFAULT_SEVERITY
    # None ise e-posta gönderilmez (varsayılan).
    email: EmailSettings | None = None
    # Ortam değişkenlerindeki e-posta ayarları, sunucu veya alıcı eksik
    # olsa bile; Ayarlar sayfasındaki form bunlarla dolar.
    email_draft: EmailSettings | None = None
    # NETWATCH_SMTP_HOST ve NETWATCH_SMTP_PASSWORD. Ayarlar sayfasından
    # sunucu değiştirilse de parola yalnızca bu sunucuya gönderilir.
    smtp_host: str | None = None
    smtp_password: str | None = field(default=None, repr=False)
    # None ise telefona bildirim gönderilmez (varsayılan).
    push: PushSettings | None = None
    # Günlük özetin saati (ör. "08:00"); None ise özet gönderilmez.
    summary_time: str | None = None
    # Ağa daha önce görülmemiş bir cihaz katılınca uyarı verilir.
    new_device_alerts: bool = True

    @property
    def database_path(self) -> Path:
        return self.data_dir / "netwatch.db"

    @property
    def allowed_origins(self) -> list[str]:
        """Tarayıcı isteklerine izin verilen yerel adresler."""

        return [f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"]

    @classmethod
    def from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> "NetWatchConfig":
        """NETWATCH_* ortam değişkenlerinden ayar nesnesi oluşturur."""

        environ = os.environ if environ is None else environ

        data_dir = environ.get("NETWATCH_DATA_DIR", "").strip()
        log_dir = environ.get("NETWATCH_LOG_DIR", "").strip()

        values: dict[str, Any] = {
            "data_dir": Path(data_dir) if data_dir else BASE_DIR / "data",
            "log_dir": Path(log_dir) if log_dir else BASE_DIR / "logs",
            "port": read_port(environ.get("NETWATCH_PORT")),
            "debug": environ.get("NETWATCH_DEBUG", "0") == "1",
            "interface": environ.get("NETWATCH_INTERFACE", "").strip() or None,
            "capture_process": environ.get("NETWATCH_CAPTURE_PROCESS", "1") != "0",
            "new_device_alerts": environ.get("NETWATCH_NEW_DEVICE_ALERTS", "1") != "0",
        }

        password = environ.get("NETWATCH_PASSWORD", "")

        if password:
            values["password"] = password

        secret_key = environ.get("NETWATCH_SECRET_KEY")

        if secret_key:
            values["secret_key"] = secret_key

        values["notify_severity"] = normalize_severity(
            environ.get("NETWATCH_NOTIFY_SEVERITY")
        )
        values["email"] = read_email_settings(environ)
        values["email_draft"] = read_email_draft(environ)
        values["smtp_host"] = environ.get("NETWATCH_SMTP_HOST", "").strip() or None
        values["smtp_password"] = environ.get("NETWATCH_SMTP_PASSWORD") or None
        values["push"] = read_push_settings(environ)
        values["summary_time"] = (
            environ.get("NETWATCH_SUMMARY_TIME", "").strip() or None
        )

        return cls(**values)


def read_push_settings(environ: Mapping[str, str]) -> PushSettings | None:
    """
    NETWATCH_PUSH_URL, NETWATCH_PUSH_FORMAT ve NETWATCH_PUSH_TOKEN
    değişkenlerinden telefon bildirimi ayarlarını okur. Biçim
    verilmezse adresten tahmin edilir (ntfy.sh, Discord, Slack).
    """

    url = environ.get("NETWATCH_PUSH_URL", "").strip()

    if not url:
        return None

    push_format = environ.get("NETWATCH_PUSH_FORMAT", "").strip().lower()

    return PushSettings(
        url=url,
        format=push_format or detect_push_format(url),
        token=environ.get("NETWATCH_PUSH_TOKEN", "").strip() or None,
    )


def read_email_settings(environ: Mapping[str, str]) -> EmailSettings | None:
    """
    NETWATCH_SMTP_* ve NETWATCH_EMAIL_TO değişkenlerinden e-posta
    ayarlarını okur. Sunucu veya alıcı yoksa e-posta kapalıdır.
    """

    draft = read_email_draft(environ)

    return draft if draft.host and draft.recipients else None


def read_email_draft(environ: Mapping[str, str]) -> EmailSettings:
    """E-posta değişkenlerini okur; sunucu veya alıcı boş olabilir."""

    host = environ.get("NETWATCH_SMTP_HOST", "").strip()
    recipients = tuple(
        address.strip()
        for address in environ.get("NETWATCH_EMAIL_TO", "").split(",")
        if address.strip()
    )

    security = environ.get("NETWATCH_SMTP_SECURITY", "starttls").strip().lower()
    default_port = {"ssl": 465, "none": 25}.get(security, 587)

    try:
        port = int(environ.get("NETWATCH_SMTP_PORT", default_port))

    except ValueError:
        port = default_port

    return EmailSettings(
        host=host,
        recipients=recipients,
        port=port if 1 <= port <= 65535 else default_port,
        security=security,
        username=environ.get("NETWATCH_SMTP_USER", "").strip() or None,
        password=environ.get("NETWATCH_SMTP_PASSWORD") or None,
        sender=environ.get("NETWATCH_EMAIL_FROM", "").strip() or None,
    )
