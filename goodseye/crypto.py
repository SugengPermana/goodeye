"""Enkripsi secret at-rest (Fernet/AES-128-CBC+HMAC) dengan master key lokal.

Master key dibuat sekali di ``~/.goodseye/key`` (mode 0600). Semua secret
(auth profile, API key, secret OOB, TOTP) dienkripsi dengan kunci ini.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from . import config

_KEY_CACHE: dict[str, bytes] = {}


class CryptoError(RuntimeError):
    pass


def _key_file() -> Path:
    return config.key_path()


def _load_or_create_key() -> bytes:
    path = _key_file()
    cache_key = str(path.resolve()) if path.exists() else str(path)
    if cache_key in _KEY_CACHE and path.exists():
        return _KEY_CACHE[cache_key]
    if path.exists():
        key = path.read_bytes().strip()
    else:
        key = Fernet.generate_key()
        path.parent.mkdir(parents=True, exist_ok=True)
        # atomic create: bila dua proses balapan, yang kalah memakai key pemenang
        try:
            fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(key)
        except FileExistsError:
            key = path.read_bytes().strip()
        except OSError:
            path.write_bytes(key)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    _KEY_CACHE[str(path.resolve())] = key
    return key


def _fernet() -> Fernet:
    key = _load_or_create_key()
    try:
        return Fernet(key)
    except Exception as exc:  # key rusak
        raise CryptoError(f"master key tidak valid: {exc}") from exc


def encrypt_str(plaintext: str) -> str:
    return _fernet().encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_str(token: str) -> str:
    if token is None:
        raise CryptoError("token kosong")
    try:
        return _fernet().decrypt(token.encode("ascii")).decode("utf-8")
    except InvalidToken as exc:
        raise CryptoError("gagal mendekripsi secret (key berbeda atau data rusak)") from exc


def encrypt_json(obj: Any) -> str:
    return encrypt_str(json.dumps(obj, ensure_ascii=False))


def decrypt_json(token: str) -> Any:
    return json.loads(decrypt_str(token))


def derive_key(label: str) -> bytes:
    """Kunci turunan (32 byte) dari master key untuk HMAC/CSRF."""
    master = base64.urlsafe_b64decode(_load_or_create_key())
    return hashlib.sha256(master + b"|" + label.encode("utf-8")).digest()


def mask(secret: str | None, visible: int = 3) -> str:
    """Samarkan secret untuk UI/API/log."""
    if not secret:
        return ""
    text = str(secret)
    if len(text) <= visible * 2:
        return "•" * max(4, len(text))
    return f"{text[:visible]}…{text[-visible:]}"


def redact_token(value: str) -> str:
    """Samarkan token di tengah string panjang (header Authorization dsb.)."""
    if not value:
        return value
    parts = value.split(" ", 1)
    if len(parts) == 2 and parts[0].lower() in {"bearer", "basic", "token", "digest", "apikey"}:
        return f"{parts[0]} {mask(parts[1], 4)}"
    return mask(value, 4)


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()
