"""
Veritabanı şeması sürümleri.

Şemanın hangi sürümde olduğu SQLite dosyasının kendi başlığında
(PRAGMA user_version) tutulur. Uygulama açılırken eksik adımlar
sırayla uygulanır:

- Her adım tek bir işlem (transaction) içinde çalışır; bir adım
  başarısız olursa o adımın hiçbir değişikliği kalmaz ve sürüm
  numarası ilerlemez.
- Var olan bir veritabanı değiştirilmeden önce yedeği alınır.
- Daha yeni bir NetWatch'ın oluşturduğu veritabanı açılmaz;
  eski kod onu bozmasın diye açık bir hata verilir.

Şemayı değiştirmek için MIGRATIONS listesinin sonuna yeni bir
adım eklenir. Yayımlanmış bir adım sonradan değiştirilmez.
"""

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from logger import get_logger

logger = get_logger(__name__)

# Yedekler veritabanının yanındaki bu klasöre yazılır.
BACKUP_FOLDER = "backups"

# Saklanan en fazla yedek sayısı; eskiler silinir.
MAX_BACKUPS = 3


class MigrationError(RuntimeError):
    """Bir geçiş adımı başarısız oldu."""


class DatabaseVersionError(RuntimeError):
    """Veritabanı bu NetWatch sürümünden daha yeni."""


@dataclass(frozen=True)
class Migration:
    version: int
    description: str
    apply: Callable[[sqlite3.Connection], None]


@dataclass(frozen=True)
class MigrationResult:
    previous_version: int
    current_version: int
    backup_path: Path | None = None

    @property
    def upgraded(self) -> bool:
        return self.current_version != self.previous_version


# --- 1: NetWatch 1.0 şeması --------------------------------------------

SCHEMA_V1 = [
    """
    CREATE TABLE IF NOT EXISTS packets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        captured_at TEXT NOT NULL,
        source_ip TEXT NOT NULL,
        destination_ip TEXT NOT NULL,
        protocol TEXT NOT NULL,
        source_port INTEGER,
        destination_port INTEGER,
        packet_length INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_type TEXT NOT NULL,
        severity TEXT NOT NULL
            CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
        message TEXT NOT NULL,
        source_ip TEXT,
        created_at TEXT NOT NULL,
        acknowledged INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS devices (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ip_address TEXT NOT NULL UNIQUE,
        mac_address TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        packet_count INTEGER NOT NULL DEFAULT 0,
        hostname TEXT,
        hostname_source TEXT
    )
    """,
    # Cihazların bağlandığı alan adları. Her cihaz, alan adı ve
    # saat için tek satır tutulur; tablo her istekte büyümez.
    """
    CREATE TABLE IF NOT EXISTS domain_visits (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        device_ip TEXT NOT NULL,
        domain TEXT NOT NULL,
        source TEXT NOT NULL,
        period_start TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        hit_count INTEGER NOT NULL DEFAULT 0,
        UNIQUE (device_ip, domain, period_start)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS settings (
        setting_key TEXT PRIMARY KEY,
        setting_value TEXT NOT NULL
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_packets_captured_at ON packets(captured_at)",
    "CREATE INDEX IF NOT EXISTS idx_packets_source_ip ON packets(source_ip)",
    "CREATE INDEX IF NOT EXISTS idx_packets_destination_ip ON packets(destination_ip)",
    "CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_source_ip ON alerts(source_ip)",
    "CREATE INDEX IF NOT EXISTS idx_alerts_type ON alerts(alert_type)",
    "CREATE INDEX IF NOT EXISTS idx_domain_visits_last_seen ON domain_visits(last_seen)",
    "CREATE INDEX IF NOT EXISTS idx_domain_visits_domain ON domain_visits(domain)",
]


def table_columns(connection: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}


def create_schema_v1(connection: sqlite3.Connection) -> None:
    """
    Yeni veritabanında 1.0 şemasını oluşturur.

    Sürüm numarası olmayan eski veritabanları (1.0 öncesi)
    da bu adımdan geçer: eksik tablolar ve indeksler
    oluşturulur, sonradan eklenen sütunlar tamamlanır.
    """

    for statement in SCHEMA_V1:
        connection.execute(statement)

    device_columns = table_columns(connection, "devices")

    # Eylül 2026 şeması: cihaz paket sayısı yoktu.
    if "packet_count" not in device_columns:
        connection.execute(
            "ALTER TABLE devices ADD COLUMN packet_count INTEGER NOT NULL DEFAULT 0"
        )

        # Döngüsel içe aktarmayı önlemek için burada içe aktarılır.
        from database import recalculate_device_packet_counts

        recalculate_device_packet_counts(connection)

    # Ekim 2026 şeması: cihaz adları yoktu.
    for column_name in ("hostname", "hostname_source"):
        if column_name not in device_columns:
            connection.execute(f"ALTER TABLE devices ADD COLUMN {column_name} TEXT")

    # 17 Aralık 2026 şeması: uyarıların görülme durumu yoktu.
    if "acknowledged" not in table_columns(connection, "alerts"):
        connection.execute(
            "ALTER TABLE alerts ADD COLUMN acknowledged INTEGER NOT NULL DEFAULT 0"
        )


# --- 2: görülmemiş uyarılar --------------------------------------------


def index_unseen_alerts(connection: sqlite3.Connection) -> None:
    """
    Menüdeki görülmemiş uyarı sayısı her sayfada hesaplanır.
    Kısmi indeks yalnızca görülmemiş uyarıları içerir; sayım
    bütün uyarı geçmişini taramaz.
    """

    connection.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_alerts_unseen
            ON alerts(id) WHERE acknowledged = 0
        """
    )


# --- 3: öğrenilmiş cihaz trafiği -----------------------------------------


def create_device_baselines(connection: sqlite3.Connection) -> None:
    """
    Cihaz başına öğrenilmiş normal trafik (baseline.py).
    Kaydedilir; böylece NetWatch yeniden başlayınca öğrenme
    baştan başlamaz.
    """

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS device_baselines (
            ip_address TEXT PRIMARY KEY,
            mean_packets REAL NOT NULL,
            variance REAL NOT NULL,
            learned_minutes INTEGER NOT NULL,
            updated_at TEXT NOT NULL
        )
        """
    )


# --- 4: uyarı susturma ----------------------------------------------------


def create_alert_snoozes(connection: sqlite3.Connection) -> None:
    """
    Susturulan cihaz ve uyarı türleri (snooze_manager.py). Boş
    sütun "hepsi" demektir; until geçince susturma biter.
    """

    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_snoozes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT,
            alert_type TEXT,
            until TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )


MIGRATIONS = [
    Migration(1, "Create the NetWatch 1.0 schema", create_schema_v1),
    Migration(2, "Index unseen alerts", index_unseen_alerts),
    Migration(3, "Store learned device traffic", create_device_baselines),
    Migration(4, "Store snoozed alerts", create_alert_snoozes),
]

SCHEMA_VERSION = MIGRATIONS[-1].version


def get_schema_version(connection: sqlite3.Connection) -> int:
    return connection.execute("PRAGMA user_version").fetchone()[0]


def has_user_tables(connection: sqlite3.Connection) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM sqlite_master "
            "WHERE type = 'table' AND name NOT LIKE 'sqlite_%' LIMIT 1"
        ).fetchone()
        is not None
    )


def backup_database(
    connection: sqlite3.Connection, database_path: Path, version: int
) -> Path:
    """
    Veritabanının tutarlı bir kopyasını alır (SQLite backup API)
    ve en yeni MAX_BACKUPS yedeği saklar.
    """

    backup_folder = database_path.parent / BACKUP_FOLDER
    backup_folder.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = backup_folder / f"{database_path.stem}-v{version}-{stamp}.db"

    target = sqlite3.connect(backup_path)

    try:
        connection.backup(target)

    finally:
        target.close()

    backups = sorted(
        backup_folder.glob(f"{database_path.stem}-v*.db"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )

    for old_backup in backups[MAX_BACKUPS:]:
        old_backup.unlink(missing_ok=True)

    return backup_path


def migrate(
    connection: sqlite3.Connection,
    database_path: Path,
    migrations: list[Migration] | None = None,
) -> MigrationResult:
    """
    Eksik geçiş adımlarını sırayla uygular.

    Bağlantı otomatik işlem modunda (isolation_level=None)
    olmalıdır; işlemler burada açıkça başlatılır.
    """

    migrations = MIGRATIONS if migrations is None else migrations
    latest_version = migrations[-1].version if migrations else 0

    previous_version = get_schema_version(connection)

    if previous_version > latest_version:
        raise DatabaseVersionError(
            f"{database_path} uses database schema version {previous_version}, "
            f"but this NetWatch only supports up to version {latest_version}. "
            "Use a newer NetWatch, or set NETWATCH_DATA_DIR to another folder."
        )

    pending = [step for step in migrations if step.version > previous_version]

    if not pending:
        return MigrationResult(previous_version, previous_version)

    backup_path = None

    if has_user_tables(connection):
        backup_path = backup_database(connection, database_path, previous_version)

        logger.info("Database backed up to %s before upgrading", backup_path)

    for step in pending:
        try:
            connection.execute("BEGIN IMMEDIATE")

            step.apply(connection)

            # Sürüm numarası da aynı işlemin parçasıdır.
            connection.execute(f"PRAGMA user_version = {int(step.version)}")

            connection.execute("COMMIT")

        except Exception as error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")

            backup_note = f" A backup is at {backup_path}." if backup_path else ""

            raise MigrationError(
                f"Database migration {step.version} ({step.description}) failed "
                f"and was rolled back: {error}.{backup_note}"
            ) from error

        logger.info(
            "Database schema upgraded to version %s: %s",
            step.version,
            step.description,
        )

    return MigrationResult(previous_version, pending[-1].version, backup_path)
