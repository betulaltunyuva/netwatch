"""
Bütün sayfaların ve API adreslerinin paylaştığı parçalar.

- main: sayfaların ve API adreslerinin bağlandığı Blueprint,
- NetWatchServices ve get_services(): uygulama örneğinin nesneleri,
- güvenlik başlıkları, statik dosya sürümü,
- veriyi değiştiren istekler için kaynak (CSRF) kontrolleri.
"""

from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from typing import Any

from flask import (
    Blueprint,
    Flask,
    abort,
    current_app,
    request,
    session,
)
from flask_socketio import SocketIO
from werkzeug.wrappers import Response

from auth import LoginLimiter
from capture_process import Monitor
from config import NetWatchConfig
from detector import ThreatDetector
from notifier import AlertNotifier


@dataclass(frozen=True)
class NetWatchServices:
    """Bir uygulama örneğinin kullandığı nesneler."""

    config: NetWatchConfig
    # Aynı süreçte çalışan NetworkMonitor veya ayrı süreçteki
    # yakalamayı yöneten CaptureProcess; ikisi de Monitor arayüzünü sağlar.
    monitor: Monitor
    detector: ThreatDetector
    socketio: SocketIO
    started_at: float = field(default_factory=monotonic)
    login_limiter: LoginLimiter = field(default_factory=LoginLimiter)
    notifier: AlertNotifier | None = None


# Sayfalar ve API adresleri. create_app() bu
# Blueprint'i her uygulama örneğine bağlar.
main = Blueprint("main", __name__)


def get_services(app: Flask | None = None) -> NetWatchServices:
    """Geçerli uygulamanın nesnelerini döndürür."""

    return (app or current_app).extensions["netwatch"]


def build_content_security_policy(port: int) -> str:
    """Sayfaların yalnızca yerel dosya ve sunucuyu kullanmasına izin verir."""

    return "; ".join(
        [
            "default-src 'self'",
            "script-src 'self'",
            "style-src 'self'",
            "img-src 'self' data:",
            f"connect-src 'self' ws://127.0.0.1:{port} ws://localhost:{port}",
            "object-src 'none'",
            "base-uri 'none'",
            "frame-ancestors 'none'",
        ]
    )


@main.after_app_request
def add_security_headers(response: Response) -> Response:
    """
    Tarayıcı yanıtlarına temel
    güvenlik başlıklarını ekler.
    """

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    # Başka sitelere adres bilgisi gönderilmez. "no-referrer"
    # kullanılmaz: o ayarda tarayıcılar NetWatch'ın kendi HTML
    # formlarında (giriş, çıkış) Origin başlığını "null" yapar ve
    # kaynak kontrolü formu reddeder.
    response.headers["Referrer-Policy"] = "same-origin"

    # Sayfaların yalnızca kendi dosyalarını
    # yüklemesine ve yerel sunucuya bağlanmasına
    # izin verir. Bütün JavaScript ve CSS kodu
    # static klasöründeki dosyalardadır; satır içi
    # script çalıştırılmaz (XSS'e karşı ek koruma).
    response.headers["Content-Security-Policy"] = current_app.config[
        "CONTENT_SECURITY_POLICY"
    ]

    return response


@main.app_url_defaults
def add_static_file_version(endpoint: str, values: dict[str, Any]) -> None:
    """
    Statik dosya adreslerine dosyanın değişme zamanını ekler.

    Dosya güncellenince adres de değiştiği için tarayıcı
    önbellekteki eski JavaScript veya CSS'i kullanmaz.
    """

    static_folder = current_app.static_folder

    if endpoint != "static" or "filename" not in values or static_folder is None:
        return

    file_path = Path(static_folder) / values["filename"]

    try:
        values["v"] = int(file_path.stat().st_mtime)

    except OSError:
        pass


def require_local_json_request() -> None:
    """
    Veriyi değiştiren istekleri yalnızca bu uygulamanın
    kendi sayfalarından kabul eder.

    Başka bir web sitesinin tarayıcı üzerinden form
    göndererek veri değiştirmesini (CSRF) engeller.
    Sitelerarası JSON istekleri tarayıcının CORS
    kontrolüne takılır.
    """

    if not request.is_json:
        abort(415, description="Requests must use application/json.")

    origin = request.headers.get("Origin")

    if origin is not None and origin not in get_services().config.allowed_origins:
        abort(403, description="Cross-origin requests are not allowed.")


def is_signed_in(config: NetWatchConfig) -> bool:
    """Parola yoksa herkes, varsa yalnızca giriş yapanlar."""

    return config.password is None or session.get("signed_in") is True


def check_request_origin() -> None:
    """Form isteklerini yalnızca NetWatch'ın kendi sayfalarından kabul eder."""

    origin = request.headers.get("Origin")

    if origin is not None and origin not in get_services().config.allowed_origins:
        abort(403, description="Cross-origin requests are not allowed.")
