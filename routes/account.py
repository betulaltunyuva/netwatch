"""Parola koruması: giriş, çıkış ve girişi olmayan isteklerin durdurulması."""

from flask import (
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask.typing import ResponseReturnValue

from auth import is_safe_next_path, password_matches
from logger import get_logger
from routes.common import check_request_origin, get_services, is_signed_in, main

logger = get_logger(__name__)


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
