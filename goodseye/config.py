"""Lokasi data runtime & konfigurasi non-rahasia Goods Eye.

Data runtime berada di ``~/.goodseye`` (bisa di-override dengan env
``GOODSEYE_HOME``). Modul ini tidak mengimpor modul lain di paket agar aman
dipakai di mana saja.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

PACKAGE_DIR = Path(__file__).resolve().parent
DATA_DIR_PKG = PACKAGE_DIR / "data"

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 2,
    "server": {"host": "127.0.0.1", "port": 8080},
    "auth": {
        "session_ttl_hours": 12,
        "password_min_length": 12,
        "login_max_attempts": 5,
        "login_window_minutes": 15,
        "login_lockout_minutes": 15,
        "totp_issuer": "Goods Eye",
    },
    "terminal": {"full_shell": False, "idle_timeout_seconds": 900},
    "scan": {
        "concurrency": 5,
        "delay": 0.5,
        "jitter": 0.3,
        "timeout": 15,
        "retries": 2,
        "user_agent": (
            "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
        ),
        "proxy": "",
        "verify_tls": True,
        "max_pages": 40,
        "max_depth": 2,
        "max_requests": 1200,
        "max_template_requests": 200,
        "ports": "top1000",
        "port_concurrency": 300,
        "port_timeout": 1.0,
        "wordlist_limit": 250,
        "allow_intrusive_templates": False,
    },
    "oob": {
        "provider": "interactsh_public",
        "server": "oast.pro",
        "self_hosted_url": "",
        "callback_base_url": "",
        "session_ttl_hours": 24,
    },
    "features": {"passive_sources": True, "smtp_probe": False, "liveness_check": False},
}


def _deep_merge(base: dict, override: dict) -> dict:
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


# --------------------------------------------------------------------------
# Path runtime
# --------------------------------------------------------------------------
def data_dir() -> Path:
    env = os.environ.get("GOODSEYE_HOME")
    base = Path(env).expanduser() if env else Path.home() / ".goodseye"
    base.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(base, 0o700)
    except OSError:
        pass
    return base


def db_path() -> Path:
    return data_dir() / "db.sqlite"


def key_path() -> Path:
    return data_dir() / "key"


def config_path() -> Path:
    return data_dir() / "config.json"


def reports_dir() -> Path:
    p = data_dir() / "reports"
    p.mkdir(parents=True, exist_ok=True)
    return p


def logs_dir() -> Path:
    p = data_dir() / "logs"
    p.mkdir(parents=True, exist_ok=True)
    return p


def user_templates_dir() -> Path:
    p = data_dir() / "templates"
    p.mkdir(parents=True, exist_ok=True)
    return p


def wordlists_dir() -> Path:
    """Wordlist bawaan ada di repo; user dapat menambah di ~/.goodseye/wordlists."""
    env = os.environ.get("GOODSEYE_WORDLISTS")
    if env:
        return Path(env)
    repo = PACKAGE_DIR.parent / "wordlists"
    if repo.is_dir():
        return repo
    return data_dir() / "wordlists"


def package_data(name: str) -> Path:
    return DATA_DIR_PKG / name


# --------------------------------------------------------------------------
# config.json
# --------------------------------------------------------------------------
def load_config() -> dict[str, Any]:
    cfg = copy.deepcopy(DEFAULT_CONFIG)
    path = config_path()
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                _deep_merge(cfg, loaded)
        except (OSError, ValueError):
            pass
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    path = config_path()
    path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def cfg_get(path: str, default: Any = None) -> Any:
    node: Any = load_config()
    for part in path.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return default
    return node


def scan_defaults() -> dict[str, Any]:
    return load_config().get("scan", {})


class _Env:
    """Akses malas ke path (selalu membaca env terkini)."""

    @property
    def home(self) -> Path:
        return data_dir()

    @property
    def db(self) -> Path:
        return db_path()

    @property
    def key(self) -> Path:
        return key_path()

    @property
    def config(self) -> Path:
        return config_path()

    @property
    def reports(self) -> Path:
        return reports_dir()

    @property
    def logs(self) -> Path:
        return logs_dir()


paths = _Env()
