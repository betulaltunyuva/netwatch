import io
import sqlite3
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import database
import migrations
from migrations import (
    MAX_BACKUPS,
    MIGRATIONS,
    SCHEMA_VERSION,
    DatabaseVersionError,
    Migration,
    MigrationError,
)
from tests.support import make_temporary_directory, use_temporary_database

# 1.0 öncesi sürümlerin gerçek şemaları (Git geçmişinden).
SCHEMA_FIXTURES = sorted((Path(__file__).parent / "fixtures" / "schemas").glob("*.sql"))


def read_schema(path):
    """Tabloları, sütunları ve indeksleri karşılaştırılabilir biçimde döndürür."""

    connection = sqlite3.connect(path)

    try:
        tables = {}

        for (name,) in connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ):
            tables[name] = {
                (row[1], row[2].upper(), row[3], row[4], row[5])
                for row in connection.execute(f"PRAGMA table_info({name})")
            }

        indexes = {
            name: " ".join(sql.replace("(", " (").split())
            for name, sql in connection.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE type = 'index' AND sql IS NOT NULL"
            )
        }

        return tables, indexes

    finally:
        connection.close()


def schema_version(path):
    connection = sqlite3.connect(path)

    try:
        return connection.execute("PRAGMA user_version").fetchone()[0]

    finally:
        connection.close()


def query(path, sql):
    connection = sqlite3.connect(path)

    try:
        return connection.execute(sql).fetchall()

    finally:
        connection.close()


def create_old_database(path, schema_file):
    """Eski şemayla, içinde veri olan bir veritabanı oluşturur."""

    connection = sqlite3.connect(path)
    connection.executescript(schema_file.read_text(encoding="utf-8"))
    connection.executescript(
        """
        INSERT INTO devices (ip_address, mac_address, first_seen, last_seen)
        VALUES ('192.168.1.7', '3c:22:fb:7a:41:0c',
                '2026-09-12 12:00:00', '2026-09-12 12:05:00');

        INSERT INTO packets (captured_at, source_ip, destination_ip, protocol,
                             source_port, destination_port, packet_length)
        VALUES ('2026-09-12 12:00:00', '192.168.1.7', '203.0.113.5', 'TCP',
                50000, 443, 60);

        INSERT INTO alerts (alert_type, severity, message, source_ip, created_at)
        VALUES ('PORT_SCAN', 'HIGH', 'old alert', '192.168.1.66',
                '2026-09-12 12:01:00');

        INSERT INTO settings (setting_key, setting_value)
        VALUES ('netwatch.PORT_SCAN_PORT_LIMIT', '25');
        """
    )
    connection.commit()
    connection.close()


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.path = use_temporary_database(self, initialize=False)

    def backups(self, path=None):
        folder = (path or self.path).parent / migrations.BACKUP_FOLDER
        return sorted(folder.glob("*.db")) if folder.exists() else []

    def test_new_database_gets_the_latest_version(self):
        result = database.init_database()

        self.assertEqual(
            (result.previous_version, result.current_version), (0, SCHEMA_VERSION)
        )
        self.assertIsNone(result.backup_path)
        self.assertEqual(schema_version(self.path), SCHEMA_VERSION)
        self.assertEqual(self.backups(), [])

    def test_running_again_changes_nothing(self):
        database.init_database()
        result = database.init_database()

        self.assertFalse(result.upgraded)
        self.assertEqual(self.backups(), [])

    def test_versions_are_numbered_from_one_without_gaps(self):
        self.assertEqual(
            [step.version for step in MIGRATIONS],
            list(range(1, len(MIGRATIONS) + 1)),
        )

    def test_every_old_schema_upgrades_to_the_new_schema(self):
        self.assertGreaterEqual(len(SCHEMA_FIXTURES), 4)

        database.init_database()
        expected_schema = read_schema(self.path)

        for schema_file in SCHEMA_FIXTURES:
            with self.subTest(schema=schema_file.stem):
                folder = make_temporary_directory(self)
                old_path = folder / "netwatch.db"
                create_old_database(old_path, schema_file)

                database.configure_database(old_path)
                result = database.init_database()

                self.assertEqual(result.previous_version, 0)
                self.assertEqual(schema_version(old_path), SCHEMA_VERSION)
                self.assertEqual(read_schema(old_path), expected_schema)

                # Veriler korunur. packet_count sütunu olmayan şemada
                # sayı paketlerden hesaplanır; olanda saklı değer kalır.
                had_packet_count = "packet_count" in schema_file.read_text(
                    encoding="utf-8"
                )

                self.assertEqual(
                    query(
                        old_path,
                        "SELECT ip_address, mac_address, packet_count, hostname "
                        "FROM devices",
                    ),
                    [
                        (
                            "192.168.1.7",
                            "3c:22:fb:7a:41:0c",
                            0 if had_packet_count else 1,
                            None,
                        )
                    ],
                )
                self.assertEqual(
                    query(old_path, "SELECT message, acknowledged FROM alerts"),
                    [("old alert", 0)],
                )
                self.assertEqual(
                    query(old_path, "SELECT COUNT(*) FROM packets"), [(1,)]
                )
                self.assertEqual(
                    query(old_path, "SELECT setting_value FROM settings"), [("25",)]
                )

                # Değişiklikten önceki hali yedeklenir.
                backups = self.backups(old_path)
                self.assertEqual(backups, [result.backup_path])
                self.assertEqual(schema_version(backups[0]), 0)
                self.assertEqual(
                    query(backups[0], "SELECT ip_address FROM devices"),
                    [("192.168.1.7",)],
                )

    def test_newer_database_is_not_opened(self):
        connection = sqlite3.connect(self.path)
        connection.execute("CREATE TABLE future (value TEXT)")
        connection.execute("PRAGMA user_version = 99")
        connection.close()

        with self.assertRaises(DatabaseVersionError) as context:
            database.init_database()

        self.assertIn("version 99", str(context.exception))
        self.assertEqual(schema_version(self.path), 99)
        self.assertEqual(self.backups(), [])

    def test_failed_step_is_rolled_back(self):
        database.init_database()

        def broken_step(connection):
            connection.execute("CREATE TABLE half_done (value TEXT)")
            connection.execute("INSERT INTO missing_table VALUES (1)")

        steps = [*MIGRATIONS, Migration(SCHEMA_VERSION + 1, "Broken", broken_step)]

        connection = sqlite3.connect(self.path, isolation_level=None)
        self.addCleanup(connection.close)

        with self.assertRaises(MigrationError) as context:
            migrations.migrate(connection, self.path, steps)

        self.assertIn("rolled back", str(context.exception))
        self.assertIn(str(self.backups()[0]), str(context.exception))
        self.assertEqual(schema_version(self.path), SCHEMA_VERSION)
        self.assertEqual(
            query(self.path, "SELECT name FROM sqlite_master WHERE name = 'half_done'"),
            [],
        )

    def test_only_the_newest_backups_are_kept(self):
        database.init_database()

        connection = sqlite3.connect(self.path)
        self.addCleanup(connection.close)

        for version in range(MAX_BACKUPS + 3):
            migrations.backup_database(connection, self.path, version)

        self.assertEqual(len(self.backups()), MAX_BACKUPS)

    def test_unseen_alert_count_uses_the_partial_index(self):
        database.init_database()

        plan = " ".join(
            row[-1]
            for row in query(
                self.path,
                "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM alerts WHERE acknowledged = 0",
            )
        )

        self.assertIn("idx_alerts_unseen", plan)


class StartupErrorTests(unittest.TestCase):
    def test_database_errors_stop_startup_with_a_clear_message(self):
        import app

        error = DatabaseVersionError("netwatch.db uses database schema version 99")
        stderr = io.StringIO()

        with (
            patch.object(app, "create_app", side_effect=error),
            patch.object(app, "run") as run,
            redirect_stderr(stderr),
        ):
            exit_code = app.start_from_command_line()

        self.assertEqual(exit_code, 1)
        run.assert_not_called()
        self.assertIn("NetWatch could not start", stderr.getvalue())
        self.assertIn("version 99", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
