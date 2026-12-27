"""Veri: dışa aktarma (CSV, PCAP) ve eski kayıtların temizlenmesi."""

import sqlite3
from io import BytesIO

from flask import (
    abort,
    jsonify,
    render_template,
    request,
    send_file,
)
from werkzeug.wrappers import Response

from database import cleanup_old_records, compact_database, get_database_size
from export_manager import (
    create_alert_csv,
    create_domain_csv,
    create_packet_csv,
    get_export_information,
)
from logger import get_logger
from routes.common import get_services, main, require_local_json_request

logger = get_logger(__name__)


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
