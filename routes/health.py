"""Sağlık kontrolü: izleme araçları ve betikler için durum."""

from time import monotonic

from flask import (
    jsonify,
)
from werkzeug.wrappers import Response

from config import __version__
from database import get_database_health, get_database_size
from routes.common import get_services, main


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
