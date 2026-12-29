"""Logging terstruktur ke file + audit log ke database."""
from __future__ import annotations

import logging
import logging.handlers
import sys

from .. import config, db
from .redaction import redact_text

_ROOT = "goodseye"
_configured_for: str | None = None


def _ensure_configured() -> None:
    global _configured_for
    logs_dir = str(config.logs_dir())
    if _configured_for == logs_dir:
        return
    logger = logging.getLogger(_ROOT)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        try:
            handler.close()
        except Exception:
            pass
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    try:
        fh = logging.handlers.RotatingFileHandler(
            f"{logs_dir}/goodseye.log", maxBytes=2_000_000, backupCount=3, encoding="utf-8"
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass
    sh = logging.StreamHandler(sys.stderr)
    sh.setLevel(logging.WARNING)
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    _configured_for = logs_dir


def get_logger(name: str = "app") -> logging.Logger:
    _ensure_configured()
    return logging.getLogger(f"{_ROOT}.{name}")


def log_event(name: str, message: str, **fields) -> None:
    """Tulis log terstruktur satu baris (field diserialisasi aman)."""
    logger = get_logger(name)
    extra = " ".join(f"{k}={redact_text(str(v), 200)!r}" for k, v in fields.items())
    logger.info("%s %s", redact_text(message, 2000), extra)


def audit(user_id: int | None, action: str, detail: str = "", ip: str = "") -> None:
    """Catat aksi penting ke audit_log (detail di-redaksi)."""
    clean = redact_text(detail or "", 2000)
    try:
        db.execute(
            "INSERT INTO audit_log(user_id, action, detail, ip, created_at) VALUES(?,?,?,?,?)",
            (user_id, action, clean, ip or "", db.now_iso()),
        )
    except Exception as exc:  # audit tidak boleh mematikan operasi utama
        get_logger("audit").warning("gagal menulis audit: %s", exc)
    get_logger("audit").info("action=%s user=%s ip=%s detail=%s", action, user_id, ip, clean)
