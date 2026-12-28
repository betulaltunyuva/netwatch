"""
Canlı güncelleme döngüsü.

Uygulama çalışırken her saniye:

- bekleyen kayıtları veritabanına yazar,
- saatte bir eski kayıtları otomatik temizler,
- canlı ağ verilerini bağlı tarayıcılara gönderir,
- yeni önemli uyarıları panele ve bildirim kanallarına iletir.
"""

from time import monotonic
from typing import Any

from flask import Flask

from database import cleanup_old_records
from logger import get_logger
from routes import NetWatchServices, get_services
from settings_manager import get_retention_days

logger = get_logger(__name__)


# Otomatik temizliğin kaç saniyede bir çalışacağı.
CLEANUP_INTERVAL_SECONDS = 3600


def send_network_updates(app: Flask) -> None:
    """
    Bekleyen kayıtları veritabanına yazar ve canlı ağ
    verilerini her saniye bağlı tarayıcılara gönderir.
    """

    services = get_services(app)
    # None: henüz temizlenmedi. monotonic() bilgisayarın açılışından
    # sayabildiği için 0 ile başlanırsa ilk temizlik bir saat gecikir.
    last_cleanup: float | None = None

    while True:
        try:
            # Bekleyen veritabanı kayıtlarını kaydeder.
            services.monitor.flush_database()

            if (
                last_cleanup is None
                or monotonic() - last_cleanup >= CLEANUP_INTERVAL_SECONDS
            ):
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
