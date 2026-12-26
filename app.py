import atexit
import sqlite3
import sys
from dataclasses import dataclass, field
from io import BytesIO
from pathlib import Path
from time import monotonic
from typing import Any

from flask import (
    Blueprint,
    Flask,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue
from flask_socketio import SocketIO
from werkzeug.wrappers import Response

from alert_manager import acknowledge_alerts, get_alerts_data, get_new_alert_count
from auth import LoginLimiter, is_safe_next_path, password_matches
from capture_process import CaptureProcess, Monitor
from config import NetWatchConfig, __version__
from database import (
    cleanup_old_records,
    compact_database,
    configure_database,
    get_database_health,
    get_database_size,
    get_history_data,
    init_database,
)
from detector import ThreatDetector
from device_manager import get_devices_data
from domain_manager import get_domains_data
from export_manager import (
    create_alert_csv,
    create_domain_csv,
    create_packet_csv,
    get_export_information,
)
from logger import configure_logging, get_logger
from migrations import DatabaseVersionError, MigrationError
from notifier import AlertNotifier
from packet_search import search_packets
from settings_manager import (
    apply_saved_detector_settings,
    get_retention_days,
    get_settings_data,
    reset_settings,
    save_settings,
)
from sniffer import NetworkMonitor
from snooze_manager import (
    SNOOZE_MINUTES,
    SnoozeError,
    create_snooze,
    end_snooze,
    get_active_snoozes,
)

logger = get_logger(__name__)


# Otomatik temizliğin kaç saniyede bir çalışacağı.
CLEANUP_INTERVAL_SECONDS = 3600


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
        notifier=AlertNotifier(
            minimum_severity=config.notify_severity,
            email=config.email,
            push=config.push,
            summary_time=config.summary_time,
        ),
    )

    # Parola verildiyse giriş yapmamış tarayıcılar canlı
    # güncellemelere bağlanamaz.
    @socketio.on("connect")
    def check_socket_sign_in(auth: Any = None) -> bool:
        return is_signed_in(config)

    app.register_blueprint(main)

    return app


def get_services(app: Flask | None = None) -> NetWatchServices:
    """Geçerli uygulamanın nesnelerini döndürür."""

    return (app or current_app).extensions["netwatch"]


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


# Parola istenmeden açılan adresler. Sağlık kontrolü trafik
# verisi içermez; izleme betikleri giriş yapmadan kullanabilir.
PUBLIC_ENDPOINTS = {"main.login", "main.health_api", "static"}


@main.before_app_request
def require_sign_in() -> ResponseReturnValue | None:
    """NETWATCH_PASSWORD verildiyse girişi olmayan istekleri durdurur."""

    if is_signed_in(get_services().config) or request.endpoint in PUBLIC_ENDPOINTS:
        return None

    if request.path.startswith("/api/"):
        return jsonify({"error": "Sign in required."}), 401

    return redirect(url_for("main.login", next=request.full_path.rstrip("?")))


@main.route("/login", methods=["GET", "POST"])
def login() -> ResponseReturnValue:
    """Parola korumasında giriş sayfası."""

    config = get_services().config
    requested_path = request.args.get("next")

    next_path = (
        requested_path
        if requested_path is not None and is_safe_next_path(requested_path)
        else url_for("main.home")
    )

    if config.password is None:
        return redirect(next_path)

    if request.method == "GET":
        return render_template("login.html", next_path=next_path, error=None)

    check_request_origin()

    limiter = get_services().login_limiter

    if limiter.is_blocked():
        error = "Too many failed attempts. Try again in a minute."
        return render_template("login.html", next_path=next_path, error=error), 429

    if not password_matches(config.password, request.form.get("password", "")):
        limiter.record_failure()

        logger.warning("Failed NetWatch sign-in attempt")

        error = "Wrong password."
        return render_template("login.html", next_path=next_path, error=error), 401

    limiter.reset()

    # Giriş öncesi oturum verisi taşınmaz (session fixation).
    session.clear()
    session["signed_in"] = True

    return redirect(next_path)


@main.route("/logout", methods=["POST"])
def logout() -> ResponseReturnValue:
    """Oturumu kapatır."""

    check_request_origin()

    session.clear()

    return redirect(url_for("main.login"))


@main.app_context_processor
def add_password_status() -> dict[str, bool]:
    """Menüde çıkış düğmesi yalnızca parola varsa görünür."""

    return {"password_enabled": get_services().config.password is not None}


@main.app_context_processor
def add_new_alert_count() -> dict[str, int]:
    """Menüdeki uyarı sayısı için görülmemiş uyarıları sayar."""

    try:
        return {"new_alert_count": get_new_alert_count()}

    except Exception:
        logger.exception("New alert count could not be read")
        return {"new_alert_count": 0}


@main.route("/")
def home() -> str:
    """Canlı ağ izleme sayfasını açar."""

    summary = get_services().monitor.get_summary()

    return render_template("index.html", summary=summary)


@main.route("/history")
def history() -> str:
    """Trafik geçmişi sayfasını açar."""

    history_data = get_history_data(minutes=60)

    return render_template("history.html", history=history_data)


@main.route("/api/history")
def history_api() -> Response:
    """Trafik geçmişini JSON olarak döndürür."""

    minutes = request.args.get("minutes", default=60)

    return jsonify(get_history_data(minutes=minutes))


@main.route("/search")
def packet_search_page() -> str:
    """Gelişmiş paket arama sayfasını açar."""

    return render_template("search.html")


@main.route("/api/packets/search")
def packet_search_api() -> Response:
    """
    Girilen filtrelere göre
    veritabanındaki paketleri arar.
    """

    result = search_packets(
        source_ip=request.args.get("source_ip", default=""),
        destination_ip=request.args.get("destination_ip", default=""),
        protocol=request.args.get("protocol", default=""),
        port=request.args.get("port", default=""),
        start_time=request.args.get("start_time", default=""),
        end_time=request.args.get("end_time", default=""),
        limit=request.args.get("limit", default=100),
    )

    return jsonify(result)


@main.route("/devices")
def devices_page() -> str:
    """Yerel ağ cihazları sayfasını açar."""

    return render_template("devices.html")


@main.route("/api/devices")
def devices_api() -> Response:
    """
    Yerel ağda tespit edilen cihazları
    JSON olarak döndürür.
    """

    detector = get_services().detector

    return jsonify(get_devices_data(detector.ANOMALY_LEARNING_MINUTES))


@main.route("/domains")
def domains_page() -> str:
    """Cihazların bağlandığı alan adları sayfasını açar."""

    return render_template("domains.html")


@main.route("/api/domains")
def domains_api() -> Response:
    """
    Cihazların bağlandığı alan adlarını
    filtrelere göre JSON olarak döndürür.
    """

    return jsonify(
        get_domains_data(
            minutes=request.args.get("minutes", default=1440),
            device_ip=request.args.get("device_ip", default=""),
            search=request.args.get("search", default=""),
            limit=request.args.get("limit", default=100),
        )
    )


@main.route("/alerts")
def alerts_page() -> str:
    """Güvenlik uyarıları sayfasını açar."""

    return render_template("alerts.html")


@main.route("/api/alerts")
def alerts_api() -> Response:
    """
    Güvenlik uyarılarını filtrelere göre
    JSON olarak döndürür.
    """

    return jsonify(
        get_alerts_data(
            minutes=request.args.get("minutes", default=1440),
            severity=request.args.get("severity", default=""),
            alert_type=request.args.get("alert_type", default=""),
            status=request.args.get("status", default="all"),
            search=request.args.get("search", default=""),
            limit=request.args.get("limit", default=200),
        )
    )


@main.post("/api/alerts/acknowledge")
def acknowledge_alerts_api() -> Response:
    """
    Seçilen uyarıları veya görülmemiş bütün
    uyarıları "görüldü" olarak işaretler.
    """

    require_local_json_request()

    request_data = request.get_json(silent=True) or {}

    acknowledged = acknowledge_alerts(
        alert_ids=request_data.get("ids"),
        acknowledge_all=request_data.get("all") is True,
    )

    return jsonify({"acknowledged": acknowledged, "new_alerts": get_new_alert_count()})


@main.route("/api/alerts/snoozes")
def snoozes_api() -> Response:
    """Etkin uyarı susturmaları."""

    return jsonify({"snoozes": get_active_snoozes(), "minutes": list(SNOOZE_MINUTES)})


@main.post("/api/alerts/snoozes")
def create_snooze_api() -> ResponseReturnValue:
    """
    Bir cihazın, bir uyarı türünün veya ikisinin uyarılarını
    bir süre susturur.
    """

    require_local_json_request()

    request_data = request.get_json(silent=True) or {}

    if not isinstance(request_data, dict):
        return jsonify({"error": "The request is not valid."}), 400

    try:
        snooze = create_snooze(
            source_ip=request_data.get("source_ip"),
            alert_type=request_data.get("alert_type"),
            minutes=request_data.get("minutes"),
        )

    except SnoozeError as error:
        return jsonify({"error": str(error)}), 400

    return jsonify({"snooze": snooze, "new_alerts": get_new_alert_count()}), 201


@main.post("/api/alerts/snoozes/end")
def end_snooze_api() -> ResponseReturnValue:
    """Susturmayı süresi dolmadan bitirir."""

    require_local_json_request()

    request_data = request.get_json(silent=True) or {}

    if not isinstance(request_data, dict) or not end_snooze(request_data.get("id")):
        return jsonify({"ended": False, "error": "The snooze was not found."}), 404

    return jsonify({"ended": True})


@main.route("/settings")
def settings_page() -> str:
    """Tespit eşikleri ve saklama süresi ayarları sayfasını açar."""

    return render_template("settings.html")


@main.route("/api/settings")
def settings_api() -> Response:
    """Geçerli ayarları JSON olarak döndürür."""

    return jsonify(get_settings_data(get_services().detector))


@main.post("/api/settings")
def save_settings_api() -> ResponseReturnValue:
    """Ayarları doğrular, kaydeder ve hemen uygular."""

    require_local_json_request()

    detector = get_services().detector

    result = save_settings(request.get_json(silent=True), detector)

    if not result["saved"]:
        return jsonify(result), 400

    # Ayrı süreçteki dedektör de yeni değerleri alır.
    get_services().monitor.apply_detector_settings(detector.get_settings())

    logger.info("Settings updated from the settings page")

    return jsonify({**result, "settings": get_settings_data(detector)})


@main.route("/api/notifications")
def notifications_api() -> Response:
    """Bildirim ayarlarının durumu (parola gösterilmez)."""

    notifier = get_services().notifier

    if notifier is None:
        return jsonify({"minimum_severity": None, "email_enabled": False})

    return jsonify(notifier.describe())


@main.post("/api/notifications/test-email")
def test_email_api() -> ResponseReturnValue:
    """Ayarlar sayfasından test e-postası gönderir."""

    require_local_json_request()

    notifier = get_services().notifier

    if notifier is None:
        return jsonify({"sent": False, "error": "Notifications are off."}), 400

    status, result = notifier.send_test_email()

    return jsonify(result), status


@main.post("/api/notifications/test-push")
def test_push_api() -> ResponseReturnValue:
    """Ayarlar sayfasından telefona test bildirimi gönderir."""

    require_local_json_request()

    notifier = get_services().notifier

    if notifier is None:
        return jsonify({"sent": False, "error": "Notifications are off."}), 400

    status, result = notifier.send_test_push()

    return jsonify(result), status


@main.post("/api/notifications/test-summary")
def test_summary_api() -> ResponseReturnValue:
    """Ayarlar sayfasından günlük özeti hemen gönderir."""

    require_local_json_request()

    notifier = get_services().notifier

    if notifier is None:
        return jsonify({"sent": False, "error": "Notifications are off."}), 400

    status, result = notifier.send_test_summary()

    return jsonify(result), status


@main.post("/api/settings/reset")
def reset_settings_api() -> Response:
    """Kaydedilmiş ayarları siler ve varsayılanlara döner."""

    require_local_json_request()

    detector = get_services().detector

    reset_settings(detector)

    get_services().monitor.apply_detector_settings(detector.get_settings())

    logger.info("Settings reset to defaults")

    return jsonify({"reset": True, "settings": get_settings_data(detector)})


@main.route("/exports")
def exports_page() -> str:
    """Dışa aktarma sayfasını açar."""

    return render_template("exports.html")


@main.route("/api/exports/info")
def exports_information_api() -> Response:
    """
    Dışa aktarılabilecek kayıt
    sayılarını JSON olarak döndürür.
    """

    export_information = get_export_information()

    export_information["pcap_packets"] = (
        get_services().monitor.get_capture_packet_count()
    )
    export_information["database_size"] = get_database_size()

    return jsonify(export_information)


@main.post("/api/data/cleanup")
def cleanup_data_api() -> Response:
    """
    Belirlenen günden eski paket ve
    güvenlik uyarısı kayıtlarını temizler.
    """

    require_local_json_request()

    request_data = request.get_json(silent=True) or {}

    result = cleanup_old_records(days=request_data.get("retention_days", 30))

    # Silinen kayıtların alanı yalnızca elle yapılan
    # temizlikte geri kazanılır; VACUUM büyük veritabanında
    # birkaç saniye sürebilir ve yazmaları bekletir.
    try:
        size_before, size_after = compact_database()

    except sqlite3.Error:
        logger.exception("Database could not be compacted")
        size_before = size_after = get_database_size()

    result["database_size_before"] = size_before
    result["database_size"] = size_after

    logger.info(
        "Old records cleaned: %s packets, %s alerts, %s devices; "
        "database %s -> %s bytes",
        result["deleted_packets"],
        result["deleted_alerts"],
        result["deleted_devices"],
        size_before,
        size_after,
    )

    return jsonify(result)


@main.route("/export/packets.csv")
def export_packets_csv() -> Response:
    """
    Kayıtlı paketleri CSV dosyası
    olarak indirir.
    """

    export_result = create_packet_csv(
        source_ip=request.args.get("source_ip", default=""),
        destination_ip=request.args.get("destination_ip", default=""),
        protocol=request.args.get("protocol", default=""),
        port=request.args.get("port", default=""),
        start_time=request.args.get("start_time", default=""),
        end_time=request.args.get("end_time", default=""),
        limit=request.args.get("limit", default=50000),
    )

    return send_file(
        export_result["buffer"],
        mimetype="text/csv",
        as_attachment=True,
        download_name=export_result["filename"],
    )


@main.route("/export/alerts.csv")
def export_alerts_csv() -> Response:
    """
    Güvenlik uyarılarını CSV
    dosyası olarak indirir.
    """

    export_result = create_alert_csv(limit=request.args.get("limit", default=10000))

    return send_file(
        export_result["buffer"],
        mimetype="text/csv",
        as_attachment=True,
        download_name=export_result["filename"],
    )


@main.route("/export/domains.csv")
def export_domains_csv() -> Response:
    """
    Cihazların alan adı etkinliğini CSV
    dosyası olarak indirir.
    """

    export_result = create_domain_csv(minutes=request.args.get("minutes", default=1440))

    return send_file(
        export_result["buffer"],
        mimetype="text/csv",
        as_attachment=True,
        download_name=export_result["filename"],
    )


@main.route("/export/capture.pcap")
def export_capture_pcap() -> Response:
    """
    Bellekte tutulan ham paketleri
    PCAP dosyası olarak indirir.
    """

    export_result = get_services().monitor.export_capture_pcap()

    if export_result is None:
        abort(400, description=("No captured packets are available for PCAP export."))

    pcap_bytes, filename = export_result

    return send_file(
        BytesIO(pcap_bytes),
        mimetype="application/vnd.tcpdump.pcap",
        as_attachment=True,
        download_name=filename,
    )


@main.route("/api/health")
def health_api() -> Response:
    """
    Uygulamanın durumunu döndürür: paket yakalama, yakalama
    süreci ve veritabanı. Bir sorun varsa HTTP 503 döner;
    böylece izleme araçları ve betikler durumu kolayca okur.
    """

    services = get_services()

    capture = services.monitor.get_health()
    capture.setdefault("process", {"separate": False})

    database_health = get_database_health()

    problems = []

    if not database_health["ok"]:
        problems.append(f"Database: {database_health['error']}")

    if capture["mode"] == "unavailable":
        problems.append(f"Capture: {capture.get('error') or 'not running'}")

    warnings = []

    if capture["mode"] == "sample":
        warnings.append("Capture: live capture is unavailable, sample data is shown.")

    for key, label in (
        ("database_error", "Database writes"),
        ("detector_error", "Detection"),
        ("device_error", "Device tracking"),
    ):
        if capture.get(key):
            warnings.append(f"{label}: {capture[key]}")

    if capture.get("dropped_records"):
        warnings.append(f"{capture['dropped_records']} records were dropped.")

    if capture["process"].get("restarts"):
        warnings.append(
            f"The capture process was restarted {capture['process']['restarts']} times."
        )

    status = "error" if problems else "degraded" if warnings else "ok"

    response = jsonify(
        {
            "status": status,
            "version": __version__,
            "uptime_seconds": round(monotonic() - services.started_at),
            "problems": problems,
            "warnings": warnings,
            "capture": capture,
            "database": {
                **database_health,
                "size_bytes": get_database_size(),
            },
        }
    )

    response.status_code = 503 if problems else 200
    response.headers["Cache-Control"] = "no-store"

    return response


def send_network_updates(app: Flask) -> None:
    """
    Bekleyen kayıtları veritabanına yazar ve canlı ağ
    verilerini her saniye bağlı tarayıcılara gönderir.
    """

    services = get_services(app)
    last_cleanup = 0.0

    while True:
        try:
            # Bekleyen veritabanı kayıtlarını kaydeder.
            services.monitor.flush_database()

            if monotonic() - last_cleanup >= CLEANUP_INTERVAL_SECONDS:
                last_cleanup = monotonic()
                run_automatic_cleanup()

            services.socketio.emit("network_update", services.monitor.get_summary())

            send_alert_notifications(services)

        except Exception:
            # Tek bir hata canlı güncellemeleri
            # tamamen durdurmamalıdır.
            logger.exception("Live update loop failed")

        services.socketio.sleep(1)


def send_alert_notifications(services: NetWatchServices) -> None:
    """
    Yeni önemli uyarıları canlı panele gönderir (masaüstü
    bildirimi için); e-posta ayarlıysa notifier e-postayı da
    arka planda gönderir.
    """

    if services.notifier is None:
        return

    alerts = services.notifier.check()

    if alerts:
        services.socketio.emit("alert_notification", {"alerts": alerts})


def run_automatic_cleanup() -> dict[str, Any] | None:
    """
    Saklama süresinden eski kayıtları otomatik olarak
    temizler. Süre ayarlar sayfasından veya
    NETWATCH_RETENTION_DAYS ile belirlenir; 0 ise
    otomatik temizlik yapılmaz.
    """

    retention_days = get_retention_days()

    if not retention_days:
        return None

    result = cleanup_old_records(days=retention_days)

    if (
        result["deleted_packets"]
        or result["deleted_alerts"]
        or result["deleted_devices"]
        or result["deleted_domains"]
    ):
        logger.info(
            "Automatic cleanup (%s days): "
            "%s packets, %s alerts, %s devices, %s domain records",
            retention_days,
            result["deleted_packets"],
            result["deleted_alerts"],
            result["deleted_devices"],
            result["deleted_domains"],
        )

    return result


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
