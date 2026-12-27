"""
NetWatch web uygulaması.

create_app() uygulamayı hazırlar, run() paket yakalamayı ve web
sunucusunu başlatır. Sayfalar ve API adresleri routes/ paketinde,
canlı güncelleme döngüsü live.py'dedir.
"""

import atexit
import sys
from typing import Any

from flask import Flask
from flask_socketio import SocketIO

from capture_process import CaptureProcess, Monitor
from config import NetWatchConfig, __version__
from database import configure_database, init_database
from live import send_network_updates
from logger import configure_logging, get_logger
from migrations import DatabaseVersionError, MigrationError
from notification_settings import read_notification_settings
from notifier import AlertNotifier
from routes import NetWatchServices, get_services, main
from routes.common import build_content_security_policy, is_signed_in
from settings_manager import apply_saved_detector_settings
from sniffer import NetworkMonitor

__all__ = ["NetWatchServices", "create_app", "get_services", "run"]

logger = get_logger(__name__)


def create_app(
    config: NetWatchConfig | None = None,
    monitor: Monitor | None = None,
) -> Flask:
    """
    Bir NetWatch uygulaması oluşturur.

    İçe aktarırken hiçbir dosya açılmaz ve paket yakalama
    başlamaz. Veritabanı, günlük dosyası ve dedektör
    burada, verilen ayarlarla hazırlanır. Ayar verilmezse
    NETWATCH_* ortam değişkenleri kullanılır.
    """

    config = config or NetWatchConfig.from_environment()

    if config.log_dir is not None:
        configure_logging(config.log_dir)

    configure_database(config.database_path)
    init_database()

    if monitor is None:
        if config.capture_process:
            # Süreç run() içinde başlatılır; burada yalnızca hazırlanır.
            monitor = CaptureProcess(config)
        else:
            monitor = NetworkMonitor(interface=config.interface)

    # Ayarlar sayfasında kaydedilmiş tespit eşiklerini uygular.
    try:
        apply_saved_detector_settings(monitor.detector)

    except Exception:
        logger.exception("Saved detection settings could not be applied")

    app = Flask(__name__)

    app.config["SECRET_KEY"] = config.secret_key

    # Oturum çerezi JavaScript'ten okunamaz ve başka sitelerden
    # gelen isteklerle gönderilmez.
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Strict"

    # Yalnızca bu adlarla gelen isteklere yanıt verilir.
    # Kötü niyetli bir sitenin alan adını 127.0.0.1'e
    # yönlendirip (DNS rebinding) verileri okumasını engeller.
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]

    app.config["CONTENT_SECURITY_POLICY"] = build_content_security_policy(config.port)

    # SocketIO bağlantısına sadece yerel adreslerden izin verir.
    socketio = SocketIO(app, cors_allowed_origins=config.allowed_origins)

    app.extensions["netwatch"] = NetWatchServices(
        config=config,
        monitor=monitor,
        detector=monitor.detector,
        socketio=socketio,
        notifier=create_notifier(config),
    )

    # Parola verildiyse giriş yapmamış tarayıcılar canlı
    # güncellemelere bağlanamaz.
    @socketio.on("connect")
    def check_socket_sign_in(auth: Any = None) -> bool:
        return is_signed_in(config)

    app.register_blueprint(main)

    return app


def create_notifier(config: NetWatchConfig) -> AlertNotifier:
    """
    Bildirimciyi Ayarlar sayfasında kaydedilen ayarlarla, yoksa
    ortam değişkenleriyle hazırlar.
    """

    try:
        settings = read_notification_settings(config)

    except Exception:
        logger.exception("Saved notification settings could not be read")

        return AlertNotifier(
            minimum_severity=config.notify_severity,
            email=config.email,
            push=config.push,
            summary_time=config.summary_time,
        )

    return AlertNotifier(
        minimum_severity=settings.minimum_severity,
        email=settings.email,
        push=config.push,
        summary_time=settings.summary_time,
    )


def run(app: Flask) -> None:
    """Paket yakalamayı başlatır ve web sunucusunu çalıştırır."""

    services = get_services(app)
    config = services.config

    services.monitor.start()

    # Uygulama kapanırken paket yakalamayı durdurur
    # ve bekleyen kayıtları veritabanına yazar.
    atexit.register(services.monitor.stop)

    services.socketio.start_background_task(send_network_updates, app)

    logger.info("NetWatch %s started on %s:%s", __version__, config.host, config.port)

    print(f"NetWatch {__version__} is running at http://{config.host}:{config.port}")

    services.socketio.run(
        app,
        host=config.host,
        port=config.port,
        debug=config.debug,
        use_reloader=False,
        # Uygulama yalnızca 127.0.0.1 üzerinde dinler.
        # Bu ayar olmadan Flask-SocketIO, terminal
        # dışında (IDE, arka plan, servis) başlatılınca
        # hata vererek kapanır.
        allow_unsafe_werkzeug=True,
    )


def start_from_command_line() -> int:
    """Komut satırından çalıştırma noktası."""

    try:
        app = create_app()

    except (DatabaseVersionError, MigrationError) as error:
        # Veritabanı açılamıyorsa uzun bir hata dökümü yerine
        # ne olduğunu ve verinin durumunu açıkça söyler.
        logger.error("Database could not be prepared: %s", error)
        print(f"NetWatch could not start: {error}", file=sys.stderr)
        return 1

    run(app)

    return 0


if __name__ == "__main__":
    raise SystemExit(start_from_command_line())
