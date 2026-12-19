import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

LOG_FILE_NAME = "netwatch.log"

# İçe aktarırken dosya açılmaz. configure_logging()
# çağrılana kadar günlükler sessizce yok sayılır; bu
# sayede testler gerçek günlük dosyasına yazmaz.
_application_logger = logging.getLogger("netwatch")
_application_logger.addHandler(logging.NullHandler())
_application_logger.setLevel(logging.INFO)
_application_logger.propagate = False


def configure_logging(log_dir: Path) -> Path:
    """
    Uygulama günlüklerini verilen klasördeki dönen
    bir dosyaya yazar. Aynı dosya için tekrar
    çağrılırsa ikinci bir handler eklemez.
    """

    log_dir = Path(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = (log_dir / LOG_FILE_NAME).resolve()

    for handler in _application_logger.handlers:
        if (
            isinstance(handler, RotatingFileHandler)
            and Path(handler.baseFilename) == log_file
        ):
            return log_file

    file_handler = RotatingFileHandler(
        log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )

    file_handler.setFormatter(
        logging.Formatter("%(asctime)s | %(levelname)s | %(name)s | %(message)s")
    )

    _application_logger.addHandler(file_handler)

    return log_file


def get_logger(name: str) -> logging.Logger:
    """NetWatch ana günlükleyicisinin bir alt günlükleyicisini döndürür."""

    return logging.getLogger(f"netwatch.{name}")
