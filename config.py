import os
import secrets
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# NetWatch sürümü. pyproject.toml ve CHANGELOG.md ile aynı
# olmalıdır; tests/test_release.py bunu kontrol eder.
__version__ = "1.4.0"

BASE_DIR = Path(__file__).resolve().parent

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 5000


def read_port(raw_value: str | None) -> int:
    """Geçerli bir port numarası döndürür; değilse varsayılanı kullanır."""

    try:
        port = int(raw_value) if raw_value is not None else DEFAULT_PORT

    except ValueError:
        return DEFAULT_PORT

    if 1 <= port <= 65535:
        return port

    return DEFAULT_PORT


@dataclass(frozen=True)
class NetWatchConfig:
    """
    Uygulamanın bütün çalışma ayarları.

    Ortam değişkenleri yalnızca from_environment() içinde
    okunur. Testler kendi geçici klasörleriyle bir ayar
    nesnesi oluşturur; böylece gerçek veritabanına ve
    günlük dosyalarına dokunmaz.
    """

    data_dir: Path
    # None ise günlükler dosyaya yazılmaz.
    log_dir: Path | None = None
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32), repr=False)
    debug: bool = False
    # None ise Scapy varsayılan ağ arayüzünü kullanır.
    interface: str | None = None
    # Paket yakalama web sunucusundan ayrı bir süreçte çalışır.
    capture_process: bool = True
    # Verilirse sayfalar ve API yalnızca bu parolayla giriş
    # yapıldıktan sonra açılır (aynı bilgisayarı kullanan
    # başka kişilere karşı). None ise giriş istenmez.
    password: str | None = field(default=None, repr=False)

    @property
    def database_path(self) -> Path:
        return self.data_dir / "netwatch.db"

    @property
    def allowed_origins(self) -> list[str]:
        """Tarayıcı isteklerine izin verilen yerel adresler."""

        return [f"http://127.0.0.1:{self.port}", f"http://localhost:{self.port}"]

    @classmethod
    def from_environment(
        cls, environ: Mapping[str, str] | None = None
    ) -> "NetWatchConfig":
        """NETWATCH_* ortam değişkenlerinden ayar nesnesi oluşturur."""

        environ = os.environ if environ is None else environ

        data_dir = environ.get("NETWATCH_DATA_DIR", "").strip()
        log_dir = environ.get("NETWATCH_LOG_DIR", "").strip()

        values: dict[str, Any] = {
            "data_dir": Path(data_dir) if data_dir else BASE_DIR / "data",
            "log_dir": Path(log_dir) if log_dir else BASE_DIR / "logs",
            "port": read_port(environ.get("NETWATCH_PORT")),
            "debug": environ.get("NETWATCH_DEBUG", "0") == "1",
            "interface": environ.get("NETWATCH_INTERFACE", "").strip() or None,
            "capture_process": environ.get("NETWATCH_CAPTURE_PROCESS", "1") != "0",
        }

        password = environ.get("NETWATCH_PASSWORD", "")

        if password:
            values["password"] = password

        secret_key = environ.get("NETWATCH_SECRET_KEY")

        if secret_key:
            values["secret_key"] = secret_key

        return cls(**values)
