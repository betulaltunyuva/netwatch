"""
Telefona anlık bildirim (webhook).

ntfy, Discord, Slack veya JSON kabul eden herhangi bir adrese
uyarı gönderir. Yalnızca Python'un kendi HTTP istemcisi
kullanılır; ek paket gerekmez. E-posta gibi varsayılan olarak
kapalıdır ve uyarı metnini bilgisayar dışına gönderir.
"""

import ipaddress
import json
import socket
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

PUSH_FORMATS = ("ntfy", "discord", "slack", "json")

PUSH_TIMEOUT_SECONDS = 10

# Telefon bildiriminde listelenen en fazla uyarı.
MAX_ALERTS_PER_PUSH = 10

# Servislerin mesaj sınırlarının altında kalınır (Discord: 2000).
MAX_PUSH_TEXT = 1800

# ntfy öncelikleri: 5 en acil (telefon sesli uyarı verir).
NTFY_PRIORITY = {"CRITICAL": "5", "HIGH": "4", "MEDIUM": "3", "LOW": "2"}

SERVICE_NAMES = {
    "ntfy": "ntfy",
    "discord": "Discord",
    "slack": "Slack",
    "json": "webhook",
}


def detect_push_format(url: str) -> str:
    """Adresten servisi tahmin eder; bilinmeyen adresler için "json"."""

    parts = urlsplit(url)
    host = (parts.hostname or "").lower()

    if host in ("discord.com", "discordapp.com") and parts.path.startswith(
        "/api/webhooks/"
    ):
        return "discord"

    if host == "hooks.slack.com":
        return "slack"

    if host == "ntfy.sh" or host.endswith(".ntfy.sh"):
        return "ntfy"

    return "json"


def is_local_host(host: str) -> bool:
    """Adres bu bilgisayarda veya yerel ağda mı (ör. kendi ntfy sunucusu)?"""

    if host == "localhost" or host.endswith(".local"):
        return True

    try:
        address = ipaddress.ip_address(host)

    except ValueError:
        return False

    return address.is_private or address.is_loopback or address.is_link_local


@dataclass(frozen=True)
class PushSettings:
    """Bildirim adresi ve biçimi."""

    # Adres gizli bir anahtar içerebilir (Discord ve Slack adresleri,
    # ntfy konusu); arayüzde ve günlükte yalnızca sunucu adı gösterilir.
    url: str = field(repr=False)
    format: str = "json"
    # Korumalı ntfy konuları için erişim anahtarı.
    token: str | None = field(default=None, repr=False)

    @property
    def host(self) -> str:
        return urlsplit(self.url).hostname or ""

    @property
    def service(self) -> str:
        return SERVICE_NAMES.get(self.format, "webhook")

    def check(self) -> str | None:
        """Ayar hatasını açıklayan metin; sorun yoksa None."""

        if self.format not in PUSH_FORMATS:
            return "NETWATCH_PUSH_FORMAT must be ntfy, discord, slack or json."

        parts = urlsplit(self.url)

        if parts.scheme not in ("https", "http") or not parts.hostname:
            return "NETWATCH_PUSH_URL must be a web address starting with https://."

        # Adres anahtar içerdiği için şifresiz bağlantı yalnızca
        # yerel ağdaki bir sunucuya (ör. kendi ntfy sunucusu) izinlidir.
        if parts.scheme == "http" and not is_local_host(parts.hostname):
            return (
                "NETWATCH_PUSH_URL must use https://; plain http:// is only "
                "allowed for a server on the local network."
            )

        return None


def describe_title(alerts: list[dict[str, Any]]) -> str:
    """Bildirim başlığı (ASCII; ntfy başlığı HTTP başlığında gider)."""

    if len(alerts) == 1:
        return f"NetWatch: {alerts[0]['severity']} {alerts[0]['alert_type']}"

    severities = {alert["severity"] for alert in alerts}
    highest = next(
        (
            level
            for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            if level in severities
        ),
        "LOW",
    )

    return f"NetWatch: {len(alerts)} alerts (highest {highest})"


def describe_alerts(alerts: list[dict[str, Any]]) -> str:
    """Bildirim metni: her uyarı için bir satır."""

    lines = [
        f"[{alert['severity']}] {alert['message']}"
        for alert in alerts[:MAX_ALERTS_PER_PUSH]
    ]

    if len(alerts) > MAX_ALERTS_PER_PUSH:
        lines.append(
            f"...and {len(alerts) - MAX_ALERTS_PER_PUSH} more on the dashboard."
        )

    text = "\n".join(lines)

    if len(text) > MAX_PUSH_TEXT:
        text = text[: MAX_PUSH_TEXT - 3] + "..."

    return text


def escape_slack(text: str) -> str:
    """
    Slack'in özel karakterlerini kaçırır. Uyarı metni cihazların
    kendi duyurduğu adları içerir; "<!channel>" gibi bir ad
    bütün kanala bildirim gönderemez.
    """

    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def build_message(
    settings: PushSettings,
    title: str,
    text: str,
    priority: str = "3",
    tags: str = "warning",
    extra: dict[str, Any] | None = None,
) -> tuple[bytes, dict[str, str]]:
    """Servisin beklediği istek gövdesini ve başlıklarını oluşturur."""

    if len(text) > MAX_PUSH_TEXT:
        text = text[: MAX_PUSH_TEXT - 3] + "..."

    headers = {"User-Agent": "NetWatch"}

    if settings.token:
        headers["Authorization"] = f"Bearer {settings.token}"

    if settings.format == "ntfy":
        headers.update(
            {
                "Title": title,
                "Priority": priority,
                "Tags": tags,
                "Content-Type": "text/plain; charset=utf-8",
            }
        )

        return text.encode("utf-8"), headers

    headers["Content-Type"] = "application/json"

    if settings.format == "discord":
        # allowed_mentions: "@everyone" gibi bir cihaz adı kimseyi etiketlemez.
        payload: dict[str, Any] = {
            "content": f"**{title}**\n{text}",
            "allowed_mentions": {"parse": []},
        }

    elif settings.format == "slack":
        payload = {"text": f"*{escape_slack(title)}*\n{escape_slack(text)}"}

    else:
        payload = {"title": title, "text": text, **(extra or {})}

    return json.dumps(payload).encode("utf-8"), headers


def build_push(
    settings: PushSettings, alerts: list[dict[str, Any]], title: str | None = None
) -> tuple[bytes, dict[str, str]]:
    """Uyarıları listeleyen bildirim."""

    severities = {alert["severity"] for alert in alerts}
    priority = max((NTFY_PRIORITY.get(level, "3") for level in severities), default="3")

    return build_message(
        settings,
        title or describe_title(alerts),
        describe_alerts(alerts),
        priority=priority,
        tags="rotating_light" if priority == "5" else "warning",
        extra={
            "alerts": [
                {
                    key: alert.get(key)
                    for key in (
                        "alert_type",
                        "severity",
                        "message",
                        "source_ip",
                        "created_at",
                    )
                }
                for alert in alerts
            ]
        },
    )


def build_test_push(settings: PushSettings) -> tuple[bytes, dict[str, str]]:
    """Ayarlar sayfasındaki düğme için test bildirimi."""

    alert = {
        "alert_type": "TEST",
        "severity": "LOW",
        "message": "Test notification from NetWatch. Phone notifications work.",
        "source_ip": None,
        "created_at": None,
    }

    return build_push(settings, [alert], title="NetWatch test notification")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """
    Yönlendirmeler izlenmez: bildirim adresi başka bir sunucuya
    yönlendirirse uyarı metni oraya gönderilmez.
    """

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def send_push(settings: PushSettings, body: bytes, headers: dict[str, str]) -> None:
    """Bildirimi gönderir; servis hata verirse istisna fırlatır."""

    request = urllib.request.Request(
        settings.url, data=body, headers=headers, method="POST"
    )

    with OPENER.open(request, timeout=PUSH_TIMEOUT_SECONDS) as response:
        response.read(1024)


def describe_push_error(settings: PushSettings, error: Exception) -> str:
    """
    Hatayı kullanıcının anlayacağı bir cümleyle açıklar. Adresin
    kendisi (gizli anahtar içerebilir) yazılmaz.
    """

    service = settings.service

    if isinstance(error, urllib.error.HTTPError):
        code = error.code

        if code in (301, 302, 303, 307, 308):
            return f"The {service} address redirects elsewhere (HTTP {code}); use the final address."

        if code in (401, 403):
            return (
                f"{service} refused the notification (HTTP {code}). "
                "Check the access token or whether the webhook is still allowed."
            )

        if code == 404:
            return (
                f"The {service} address was not found (HTTP 404). "
                "The webhook may have been deleted; check NETWATCH_PUSH_URL."
            )

        if code == 429:
            return f"{service} is limiting requests (HTTP 429). Try again in a minute."

        return f"{service} did not accept the notification (HTTP {code})."

    reason = error.reason if isinstance(error, urllib.error.URLError) else error

    if isinstance(reason, ssl.SSLError):
        return f"The secure connection to {settings.host} failed."

    if isinstance(reason, (socket.timeout, TimeoutError)):
        return f"{settings.host} did not answer within {PUSH_TIMEOUT_SECONDS} seconds."

    return f"Could not connect to {settings.host}. Check the address and the internet connection."
