"""
Testler için ortak yardımcılar.

Her test kendi geçici klasörünü kullanır. Veritabanı
yolu test bitince eski hâline (genellikle "yapılandırılmamış")
döner; böylece bir sonraki test yanlışlıkla bir önceki
testin veya gerçek uygulamanın veritabanını kullanamaz.
"""

import tempfile
from pathlib import Path

import database
from config import NetWatchConfig


def _cleanup_registrar(test):
    """TestCase örneği için addCleanup, sınıfı için addClassCleanup döndürür."""

    if isinstance(test, type):
        return test.addClassCleanup

    return test.addCleanup


def make_temporary_directory(test) -> Path:
    """Test bitince silinen geçici bir klasör oluşturur."""

    register_cleanup = _cleanup_registrar(test)

    directory = tempfile.TemporaryDirectory()
    register_cleanup(directory.cleanup)

    return Path(directory.name)


def use_temporary_database(test, filename="test.db", initialize=True) -> Path:
    """
    Testi geçici bir veritabanına yönlendirir ve yolunu döndürür.

    setUp içinde self ile, setUpClass içinde cls ile çağrılır.
    """

    register_cleanup = _cleanup_registrar(test)
    database_path = make_temporary_directory(test) / filename

    previous_path = database.configure_database(database_path)
    register_cleanup(database.configure_database, previous_path)

    if initialize:
        database.init_database()

    return database_path


def create_test_app(test, monitor=None, **config_options):
    """
    Geçici veri klasörü kullanan ve günlükleri dosyaya
    yazmayan bir uygulama oluşturur.
    """

    # Flask kurulu değilse bu modülü kullanan diğer
    # testler yine çalışabilsin diye burada içe aktarılır.
    from app import create_app

    register_cleanup = _cleanup_registrar(test)
    data_dir = make_temporary_directory(test)

    register_cleanup(database.configure_database, database.DATABASE_PATH)

    config = NetWatchConfig(
        data_dir=data_dir, log_dir=None, secret_key="test", **config_options
    )

    # Testler ayrı yakalama süreci başlatmaz; monitör aynı süreçte
    # çalışır ve hiç başlatılmaz (paket yakalanmaz).
    if monitor is None:
        from sniffer import NetworkMonitor

        monitor = NetworkMonitor()

    app = create_app(config, monitor=monitor)
    app.config["TESTING"] = True

    return app
