"""Trafik sayfaları: canlı panel, geçmiş, paket arama, cihazlar, alan adları."""

from flask import (
    jsonify,
    render_template,
    request,
)
from werkzeug.wrappers import Response

from database import get_history_data
from device_manager import get_devices_data
from domain_manager import get_domains_data
from packet_search import search_packets
from routes.common import get_services, main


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
