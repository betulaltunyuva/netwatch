"""
Uygulamanın içe aktarılırken dosya açmadığını ve
testlerin gerçek veritabanına ulaşamadığını doğrular.
"""

import importlib.util
import json
import logging
import os
import subprocess
import sys
import unittest
from logging.handlers import RotatingFileHandler
from pathlib import Path

import database
from config import NetWatchConfig
from tests.support import create_test_app, make_temporary_directory

PROJECT_DIR = Path(__file__).resolve().parent.parent

FLASK_AVAILABLE = importlib.util.find_spec("flask_socketio") is not None

IMPORT_CHECK = """
import json, logging
import alert_manager, app, config, database, detector, device_manager
import domain_manager, export_manager, packet_search, settings_manager, sniffer
import channels, live, mailer, notifier, push, routes, snooze_manager, summary
import capture.packets, capture.records, capture.state, capture.status
import detection.arp, detection.scans, detection.volume, notification_settings, trusted_devices
handlers = logging.getLogger("netwatch").handlers
print(json.dumps({
    "database_path": None if database.DATABASE_PATH is None else str(database.DATABASE_PATH),
    "file_handlers": sum(type(h).__name__ == "RotatingFileHandler" for h in handlers),
    "module_singletons": [
        name for module, name in ((sniffer, "monitor"), (detector, "threat_detector"), (app, "app"))
        if hasattr(module, name)
    ],
}))
"""


class ImportSideEffectTests(unittest.TestCase):
    @unittest.skipUnless(FLASK_AVAILABLE, "Flask dependencies are not installed.")
    def test_importing_modules_opens_no_files(self):
        data_dir = make_temporary_directory(self) / "data"
        log_dir = make_temporary_directory(self) / "logs"

        environment = dict(
            os.environ,
            NETWATCH_DATA_DIR=str(data_dir),
            NETWATCH_LOG_DIR=str(log_dir),
        )

        # Temiz bir Python sürecinde içe aktarılır; bu testin
        # kendi içe aktarmaları sonucu etkilemez.
        result = subprocess.run(
            [sys.executable, "-c", IMPORT_CHECK],
            cwd=PROJECT_DIR,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
            check=True,
        )

        report = json.loads(result.stdout.strip().splitlines()[-1])

        self.assertIsNone(report["database_path"])
        self.assertEqual(report["file_handlers"], 0)
        self.assertEqual(report["module_singletons"], [])
        self.assertFalse(data_dir.exists())
        self.assertFalse(log_dir.exists())

    def test_unconfigured_database_cannot_be_opened(self):
        previous_path = database.configure_database(None)
        self.addCleanup(database.configure_database, previous_path)

        with self.assertRaises(database.DatabaseNotConfiguredError):
            database.get_connection()


@unittest.skipUnless(FLASK_AVAILABLE, "Flask dependencies are not installed.")
class AppFactoryTests(unittest.TestCase):
    def test_app_uses_only_the_configured_folders(self):
        app = create_test_app(self)
        config = app.extensions["netwatch"].config

        self.assertEqual(database.DATABASE_PATH, config.database_path)
        self.assertTrue(config.database_path.exists())
        self.assertNotEqual(
            config.database_path.resolve().parent, (PROJECT_DIR / "data").resolve()
        )

        handlers = logging.getLogger("netwatch").handlers
        self.assertFalse(any(isinstance(h, RotatingFileHandler) for h in handlers))

    def test_log_file_is_written_to_the_configured_folder(self):
        from app import create_app

        data_dir = make_temporary_directory(self)
        log_dir = make_temporary_directory(self) / "logs"

        self.addCleanup(database.configure_database, database.DATABASE_PATH)
        self.addCleanup(self.remove_file_handlers)

        create_app(NetWatchConfig(data_dir=data_dir, log_dir=log_dir))

        self.assertTrue((log_dir / "netwatch.log").exists())

    @staticmethod
    def remove_file_handlers():
        application_logger = logging.getLogger("netwatch")

        for handler in list(application_logger.handlers):
            if isinstance(handler, RotatingFileHandler):
                application_logger.removeHandler(handler)
                handler.close()

    def test_each_app_has_its_own_detector(self):
        first_app = create_test_app(self)
        second_app = create_test_app(self)

        first_detector = first_app.extensions["netwatch"].detector
        second_detector = second_app.extensions["netwatch"].detector

        response = second_app.test_client().post(
            "/api/settings", json={"PORT_SCAN_PORT_LIMIT": 40}
        )

        self.assertEqual(response.status_code, 200)
        self.assertIsNot(first_detector, second_detector)
        self.assertEqual(second_detector.PORT_SCAN_PORT_LIMIT, 40)
        self.assertEqual(first_detector.PORT_SCAN_PORT_LIMIT, 15)

    def test_monitor_uses_the_app_detector(self):
        app = create_test_app(self)
        services = app.extensions["netwatch"]

        self.assertIs(services.monitor.detector, services.detector)


class ConfigTests(unittest.TestCase):
    def test_values_are_read_from_environment(self):
        config = NetWatchConfig.from_environment(
            {
                "NETWATCH_DATA_DIR": "custom-data",
                "NETWATCH_LOG_DIR": "custom-logs",
                "NETWATCH_PORT": "8080",
                "NETWATCH_DEBUG": "1",
                "NETWATCH_INTERFACE": " Wi-Fi ",
                "NETWATCH_SECRET_KEY": "fixed",
            }
        )

        self.assertEqual(config.database_path, Path("custom-data") / "netwatch.db")
        self.assertEqual(config.log_dir, Path("custom-logs"))
        self.assertEqual(config.port, 8080)
        self.assertTrue(config.debug)
        self.assertEqual(config.interface, "Wi-Fi")
        self.assertEqual(config.secret_key, "fixed")
        self.assertIn("http://localhost:8080", config.allowed_origins)

    def test_invalid_or_missing_values_use_defaults(self):
        for port in ("abc", "0", "70000"):
            with self.subTest(port=port):
                config = NetWatchConfig.from_environment({"NETWATCH_PORT": port})
                self.assertEqual(config.port, 5000)

        config = NetWatchConfig.from_environment({})

        self.assertEqual(config.data_dir, PROJECT_DIR / "data")
        self.assertIsNone(config.interface)
        self.assertFalse(config.debug)
        self.assertEqual(len(config.secret_key), 64)

    def test_secret_key_is_not_shown_in_repr(self):
        config = NetWatchConfig(data_dir=Path("x"), secret_key="do-not-print")

        self.assertNotIn("do-not-print", repr(config))


if __name__ == "__main__":
    unittest.main()
