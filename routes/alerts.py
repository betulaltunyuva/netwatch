"""Uyarılar: liste, görüldü olarak işaretleme ve susturma."""

from flask import (
    jsonify,
    render_template,
    request,
)
from flask.typing import ResponseReturnValue
from werkzeug.wrappers import Response

from alert_manager import acknowledge_alerts, get_alerts_data, get_new_alert_count
from logger import get_logger
from routes.common import main, require_local_json_request
from snooze_manager import (
    SNOOZE_MINUTES,
    SnoozeError,
    create_snooze,
    end_snooze,
    get_active_snoozes,
)

logger = get_logger(__name__)


@main.app_context_processor
def add_new_alert_count() -> dict[str, int]:
    """Menüdeki uyarı sayısı için görülmemiş uyarıları sayar."""

    try:
        return {"new_alert_count": get_new_alert_count()}

    except Exception:
        logger.exception("New alert count could not be read")
        return {"new_alert_count": 0}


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
