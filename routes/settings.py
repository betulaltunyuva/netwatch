"""Ayarlar: tespit eşikleri, saklama süresi ve bildirim durumu."""

from flask import (
    jsonify,
    render_template,
    request,
)
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response

from logger import get_logger
from notification_settings import (
    apply_notification_settings,
    describe_notification_settings,
    reset_notification_form,
    save_notification_form,
)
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

    services = get_services()

    if services.notifier is None:
        return jsonify({"minimum_severity": None, "email_enabled": False})

    return jsonify(describe_notification_settings(services.notifier, services.config))


@main.post("/api/notifications")
def save_notifications_api() -> ResponseReturnValue:
    """
    Bildirim ayarlarını doğrular, kaydeder ve yeniden başlatmadan
    uygular. Parola ve telefon adresi buradan değiştirilemez.
    """

    require_local_json_request()

    services = get_services()

    if services.notifier is None:
        return jsonify(
            {"saved": False, "errors": {"form": "Notifications are off."}}
        ), 400

    errors = save_notification_form(request.get_json(silent=True))

    if errors:
        return jsonify({"saved": False, "errors": errors}), 400

    apply_notification_settings(services.notifier, services.config)

    logger.info("Notification settings updated from the settings page")

    return jsonify(
        {
            "saved": True,
            **describe_notification_settings(services.notifier, services.config),
        }
    )


@main.post("/api/notifications/reset")
def reset_notifications_api() -> ResponseReturnValue:
    """Sayfada kaydedilen bildirim ayarlarını siler; ortam değişkenleri geçerli olur."""

    require_local_json_request()

    services = get_services()

    if services.notifier is None:
        return jsonify({"reset": False}), 400

    reset_notification_form()
    apply_notification_settings(services.notifier, services.config)

    logger.info("Notification settings reset to the environment variables")

    return jsonify(
        {
            "reset": True,
            **describe_notification_settings(services.notifier, services.config),
        }
    )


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
