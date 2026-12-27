"""
Bildirim kanalları: e-posta ve telefon.

Bütün kanallar aynı kurallarla çalışır; kurallar Channel sınıfında
bir kez yazılır:

- Uyarılar biriktirilir. İlk uyarı hemen gider, sonrakiler kanalın
  sıklık sınırı dolunca tek mesajda toplu gönderilir; saldırı
  sırasında posta kutusu dolmaz, telefon sürekli çalmaz.
- Gönderim arka planda yapılır; yavaş bir sunucu canlı paneli
  bekletmez.
- Ayarlar sayfasındaki test düğmesi en fazla 10 saniyede bir çalışır
  ve hatayı kullanıcının anlayacağı bir cümleyle döndürür.
- Hatalar günlüğe parola, sunucu yanıtı veya gizli adres olmadan,
  yalnızca sunucu adı ve hata türüyle yazılır.

Yeni bir kanal için Channel'dan türeyen ve mesajı oluşturup gönderen
bir sınıf yazmak yeter.
"""

import smtplib
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable
from email.message import EmailMessage
from time import monotonic
from typing import Any, ClassVar

from logger import get_logger
from mailer import (
    EmailSettings,
    build_email,
    build_summary_email,
    build_test_email,
    describe_email_error,
    send_email,
)
from push import (
    PushSettings,
    build_message,
    build_push,
    build_test_push,
    describe_push_error,
    send_push,
)

# Bildirimlerin günlükte tek yerde görünmesi için notifier ile aynı ad.
logger = get_logger("notifier")

# Ayarlar sayfasındaki test düğmeleri en fazla bu sıklıkta çalışır.
TEST_INTERVAL_SECONDS = 10

# Saldırı sırasında en fazla dakikada bir e-posta.
EMAIL_INTERVAL_SECONDS = 60

# Telefon en fazla 30 saniyede bir çalar.
PUSH_INTERVAL_SECONDS = 30

EmailSender = Callable[[EmailSettings, EmailMessage], None]
PushSender = Callable[[PushSettings, bytes, dict[str, str]], None]
PushPayload = tuple[bytes, dict[str, str]]


class Channel(ABC):
    """Uyarıları bir yere ileten kanal."""

    # Ayarlar sayfasındaki ve API'deki adı.
    name: ClassVar[str]
    # Günlükte: "Alert email", "Summary phone notification".
    noun: ClassVar[str]
    test_noun: ClassVar[str]
    # İki toplu gönderim arasındaki en kısa süre (saniye).
    interval: ClassVar[float]
    # Gönderim hatası sayılan istisnalar; diğerleri programlama hatasıdır.
    errors: ClassVar[tuple[type[Exception], ...]] = (OSError,)

    def __init__(self, clock: Callable[[], float] = monotonic) -> None:
        self.clock = clock
        self.pending: list[dict[str, Any]] = []
        self.last_sent: float | None = None
        self.thread: threading.Thread | None = None
        self.last_test: float | None = None

    # --- Her kanalın kendi yazdığı kısım ---------------------------------

    @property
    @abstractmethod
    def target(self) -> str:
        """Günlükte gösterilen sunucu; gizli bir adres içermez."""

    @abstractmethod
    def describe(self) -> dict[str, Any]:
        """Ayarlar sayfası için durum (parola ve gizli adres olmadan)."""

    @abstractmethod
    def build_alerts(self, alerts: list[dict[str, Any]]) -> Any:
        """Uyarıları listeleyen mesaj."""

    @abstractmethod
    def build_test(self) -> Any:
        """Ayarların çalıştığını gösteren mesaj."""

    @abstractmethod
    def build_summary(self, title: str, text: str, data: dict[str, Any]) -> Any:
        """Günlük özet mesajı."""

    @abstractmethod
    def send(self, message: Any) -> None:
        """Mesajı gönderir; başarısız olursa errors'daki bir istisna fırlatır."""

    @abstractmethod
    def explain(self, error: Exception) -> str:
        """Hatayı kullanıcının anlayacağı bir cümleyle açıklar."""

    @abstractmethod
    def test_result(self) -> dict[str, Any]:
        """Başarılı test gönderiminin yanıtına eklenenler."""

    # --- Bütün kanallar için ortak kısım ---------------------------------

    def deliver(self, message: Any, what: str) -> str | None:
        """Mesajı gönderir; hata varsa açıklamasını döndürür."""

        try:
            self.send(message)

        except self.errors as error:
            logger.warning(
                "%s could not be sent to %s (%s)",
                what,
                self.target,
                type(error).__name__,
            )
            return self.explain(error)

        return None

    def queue(self, alerts: list[dict[str, Any]]) -> None:
        self.pending.extend(alerts)

    def flush(self) -> None:
        """Bekleyen uyarıları, sıklık sınırı izin veriyorsa arka planda gönderir."""

        if not self.pending:
            return

        # Önceki gönderim sürüyorsa uyarılar bir sonrakine kalır.
        if self.thread is not None and self.thread.is_alive():
            return

        now = self.clock()

        if self.last_sent is not None and now - self.last_sent < self.interval:
            return

        alerts, self.pending = self.pending, []
        self.last_sent = now

        self.thread = threading.Thread(
            target=self.deliver_alerts,
            args=(self.build_alerts(alerts), len(alerts)),
            name=f"netwatch-{self.name}",
            daemon=True,
        )
        self.thread.start()

    def deliver_alerts(self, message: Any, count: int) -> None:
        if self.deliver(message, f"Alert {self.noun}") is None:
            logger.info("Alert %s sent for %s alert(s)", self.noun, count)

    def send_test(self) -> tuple[int, dict[str, Any]]:
        """Test mesajını hemen gönderir; (HTTP durumu, yanıt) döndürür."""

        now = self.clock()

        if self.last_test is not None and now - self.last_test < TEST_INTERVAL_SECONDS:
            return 429, {
                "sent": False,
                "error": f"Please wait a few seconds before sending another {self.test_noun}.",
            }

        self.last_test = now

        error = self.deliver(self.build_test(), self.test_noun.capitalize())

        if error:
            return 502, {"sent": False, "error": error}

        logger.info("%s sent", self.test_noun.capitalize())

        return 200, {"sent": True, **self.test_result()}


class EmailChannel(Channel):
    name = "email"
    noun = "email"
    test_noun = "test email"
    interval = EMAIL_INTERVAL_SECONDS
    errors = (OSError, smtplib.SMTPException)

    def __init__(
        self,
        settings: EmailSettings,
        sender: EmailSender = send_email,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        super().__init__(clock)
        self.settings = settings
        self.sender = sender

    @property
    def target(self) -> str:
        return f"{self.settings.host}:{self.settings.port}"

    def describe(self) -> dict[str, Any]:
        settings = self.settings

        return {
            "server": self.target,
            "security": settings.security,
            "sender": settings.from_address,
            "recipients": list(settings.recipients),
            "signs_in": bool(settings.username and settings.password),
        }

    def build_alerts(self, alerts: list[dict[str, Any]]) -> EmailMessage:
        return build_email(self.settings, alerts)

    def build_test(self) -> EmailMessage:
        return build_test_email(self.settings)

    def build_summary(
        self, title: str, text: str, data: dict[str, Any]
    ) -> EmailMessage:
        return build_summary_email(self.settings, title, text)

    def send(self, message: EmailMessage) -> None:
        self.sender(self.settings, message)

    def explain(self, error: Exception) -> str:
        return describe_email_error(self.settings, error)

    def test_result(self) -> dict[str, Any]:
        return {"recipients": list(self.settings.recipients)}


class PushChannel(Channel):
    name = "phone"
    noun = "phone notification"
    test_noun = "test notification"
    interval = PUSH_INTERVAL_SECONDS
    # URLError ve HTTPError da OSError'dır.
    errors = (OSError,)

    def __init__(
        self,
        settings: PushSettings,
        sender: PushSender = send_push,
        clock: Callable[[], float] = monotonic,
    ) -> None:
        super().__init__(clock)
        self.settings = settings
        self.sender = sender

    @property
    def target(self) -> str:
        # Adresin yolu gizli anahtar içerebilir; yalnızca sunucu yazılır.
        return self.settings.host

    def describe(self) -> dict[str, Any]:
        return {"service": self.settings.service, "host": self.settings.host}

    def build_alerts(self, alerts: list[dict[str, Any]]) -> PushPayload:
        return build_push(self.settings, alerts)

    def build_test(self) -> PushPayload:
        return build_test_push(self.settings)

    def build_summary(self, title: str, text: str, data: dict[str, Any]) -> PushPayload:
        return build_message(
            self.settings, title, text, tags="bar_chart", extra={"summary": data}
        )

    def send(self, message: PushPayload) -> None:
        self.sender(self.settings, *message)

    def explain(self, error: Exception) -> str:
        return describe_push_error(self.settings, error)

    def test_result(self) -> dict[str, Any]:
        return {"service": self.settings.service}
