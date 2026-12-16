"""Logging chung: ghi ra man hinh (journald khi chay systemd) va file logs/al.log co xoay vong."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from al.common.config import get_settings

_FMT = "%(asctime)s %(levelname)-7s [%(name)s] %(message)s"
_configured = False


def setup_logging() -> None:
    global _configured
    if _configured:
        return
    s = get_settings()
    level = getattr(logging, str(s.get("logging.level", "INFO")).upper(), logging.INFO)
    root = logging.getLogger("al")
    root.setLevel(level)

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter(_FMT))
    root.addHandler(console)

    log_dir = s.path("logs")
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            log_dir / s.get("logging.file", "al.log"),
            maxBytes=int(s.get("logging.max_mb", 10)) * 1024 * 1024,
            backupCount=int(s.get("logging.backups", 5)),
            encoding="utf-8",
        )
        fh.setFormatter(logging.Formatter(_FMT))
        root.addHandler(fh)
    except OSError as e:  # van chay duoc neu khong ghi duoc file log
        root.warning("Khong ghi duoc file log (%s), chi log ra man hinh", e)
    _configured = True


def get_logger(name: str) -> logging.Logger:
    """get_logger("malware") -> logger 'al.malware'"""
    setup_logging()
    return logging.getLogger(f"al.{name}")
