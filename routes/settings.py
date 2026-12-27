"""Ayarlar: tespit eşikleri, saklama süresi ve bildirim durumu."""

from flask import (
    jsonify,
    render_template,
    request,
)
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response

from logger import get_logger
from routes.common import get_services, main, require_local_json_request
from settings_manager import get_settings_data, reset_settings, save_settings

logger = get_logger(__name__)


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


@main.post("/api/settings/reset")
def reset_settings_api() -> Response:
    """Kaydedilmiş ayarları siler ve varsayılanlara döner."""

    require_local_json_request()

    detector = get_services().detector

    reset_settings(detector)

    get_services().monitor.apply_detector_settings(detector.get_settings())

    logger.info("Settings reset to defaults")

    return jsonify({"reset": True, "settings": get_settings_data(detector)})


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
