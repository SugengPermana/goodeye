"""Autentikasi: password Argon2id, session, CSRF, TOTP 2FA, recovery codes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
import urllib.parse
from datetime import timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config, crypto, db

_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
_DUMMY_HASH = _hasher.hash("goodseye-timing-equalizer")

PASSWORD_MIN_LENGTH = 12


# --------------------------------------------------------------------------
# Password
# --------------------------------------------------------------------------
def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password_hash(password_hash: str, password: str) -> bool:
    if not password_hash or password is None:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except Exception:
        return False


def password_problem(password: str, username: str = "") -> str | None:
    """Return pesan kesalahan bila password lemah, atau None bila OK."""
    if not isinstance(password, str) or len(password) < PASSWORD_MIN_LENGTH:
        return f"Password minimal {PASSWORD_MIN_LENGTH} karakter."
    if len(password) > 256:
        return "Password maksimal 256 karakter."
    if username and username.lower() in password.lower():
        return "Password tidak boleh mengandung username."
    if len(set(password)) < 4:
        return "Password terlalu sederhana (gunakan variasi karakter lebih banyak)."
    return None


# --------------------------------------------------------------------------
# User
# --------------------------------------------------------------------------
def _public_user(row: dict | None) -> dict | None:
    if not row:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "totp_enabled": bool(row.get("totp_enabled")),
        "created_at": row.get("created_at"),
        "last_login": row.get("last_login"),
    }


def get_user_row(user_id: int) -> dict | None:
    return db.query_one("SELECT * FROM users WHERE id = ?", (user_id,))


def get_user_row_by_username(username: str) -> dict | None:
    return db.query_one("SELECT * FROM users WHERE lower(username) = lower(?)", (username.strip(),))


def get_user(user_id: int) -> dict | None:
    return _public_user(get_user_row(user_id))


def create_user(username: str, password: str, conn=None) -> int:
    username = (username or "").strip()
    if not username or len(username) > 64 or any(c.isspace() for c in username):
        raise ValueError("Username tidak valid (1–64 karakter, tanpa spasi).")
    problem = password_problem(password, username)
    if problem:
        raise ValueError(problem)
    if get_user_row_by_username(username):
        raise ValueError("Username sudah dipakai.")
    return db.execute(
        "INSERT INTO users(username, password_hash, created_at) VALUES(?,?,?)",
        (username, hash_password(password), db.now_iso()),
        conn=conn,
    )


def authenticate(username: str, password: str) -> dict | None:
    """Verifikasi kredensial; return row user bila cocok."""
    row = get_user_row_by_username(username)
    if not row:
        verify_password_hash(_DUMMY_HASH, password or "")
        return None
    if not verify_password_hash(row["password_hash"], password or ""):
        return None
    if password_needs_rehash(row["password_hash"]):
        db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(password), row["id"]))
    return row


def change_password(user_id: int, current_password: str, new_password: str, keep_session_id: int | None = None) -> None:
    row = get_user_row(user_id)
    if not row:
        raise ValueError("User tidak ditemukan.")
    if not verify_password_hash(row["password_hash"], current_password or ""):
        raise ValueError("Password saat ini salah.")
    problem = password_problem(new_password, row["username"])
    if problem:
        raise ValueError(problem)
    if verify_password_hash(row["password_hash"], new_password):
        raise ValueError("Password baru tidak boleh sama dengan password lama.")
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (hash_password(new_password), user_id))
    revoke_other_sessions(user_id, keep_session_id)


def set_username(user_id: int, new_username: str, password: str) -> str:
    row = get_user_row(user_id)
    if not row:
        raise ValueError("User tidak ditemukan.")
    if not verify_password_hash(row["password_hash"], password or ""):
        raise ValueError("Password salah.")
    new_username = (new_username or "").strip()
    if not new_username or len(new_username) > 64 or any(c.isspace() for c in new_username):
        raise ValueError("Username tidak valid (1–64 karakter, tanpa spasi).")
    other = get_user_row_by_username(new_username)
    if other and other["id"] != user_id:
        raise ValueError("Username sudah dipakai.")
    db.execute("UPDATE users SET username = ? WHERE id = ?", (new_username, user_id))
    return new_username


def count_users() -> int:
    row = db.query_one("SELECT COUNT(*) AS n FROM users")
    return int(row["n"]) if row else 0


def first_user() -> dict | None:
    return db.query_one("SELECT * FROM users ORDER BY id LIMIT 1")


# --------------------------------------------------------------------------
# Session
# --------------------------------------------------------------------------
def _ttl_hours() -> float:
    return float(config.cfg_get("auth.session_ttl_hours", 12) or 12)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id: int, ip: str = "", user_agent: str = "", ttl_hours: float | None = None) -> tuple[str, dict]:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    now = db.utcnow()
    expires = now + timedelta(hours=float(ttl_hours if ttl_hours is not None else _ttl_hours()))
    db.execute(
        "INSERT INTO sessions(user_id, token_hash, csrf_token, expires_at, ip, user_agent, created_at) VALUES(?,?,?,?,?,?,?)",
        (
            user_id,
            _token_hash(token),
            csrf,
            expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            (ip or "")[:100],
            (user_agent or "")[:300],
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )
    row = db.query_one("SELECT * FROM sessions WHERE token_hash = ?", (_token_hash(token),))
    return token, row


def lookup_session(token: str | None) -> dict | None:
    """Return gabungan session + user bila valid & belum kedaluwarsa."""
    if not token:
        return None
    row = db.query_one(
        "SELECT s.*, u.username, u.totp_enabled FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
        (_token_hash(token),),
    )
    if not row or row.get("revoked"):
        return None
    exp = db.parse_iso(row.get("expires_at"))
    if not exp or exp <= db.utcnow():
        return None
    return row


def get_session(session_id: int) -> dict | None:
    return db.query_one("SELECT * FROM sessions WHERE id = ?", (session_id,))


def set_last_login(user_id: int) -> None:
    db.execute("UPDATE users SET last_login = ? WHERE id = ?", (db.now_iso(), user_id))


def revoke_by_token(token: str) -> None:
    db.execute("UPDATE sessions SET revoked = 1 WHERE token_hash = ?", (_token_hash(token),))


def revoke_session(session_id: int, user_id: int | None = None) -> bool:
    if user_id is not None:
        row = db.query_one("SELECT id FROM sessions WHERE id = ? AND user_id = ?", (session_id, user_id))
    else:
        row = db.query_one("SELECT id FROM sessions WHERE id = ?", (session_id,))
    if not row:
        return False
    db.execute("UPDATE sessions SET revoked = 1 WHERE id = ?", (session_id,))
    return True


def revoke_other_sessions(user_id: int, keep_session_id: int | None = None) -> int:
    if keep_session_id is None:
        cur = db.connect()
        try:
            n = cur.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0", (user_id,)).rowcount
            cur.commit()
            return int(n)
        finally:
            cur.close()
    cur = db.connect()
    try:
        n = cur.execute(
            "UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0 AND id != ?",
            (user_id, keep_session_id),
        ).rowcount
        cur.commit()
        return int(n)
    finally:
        cur.close()


def revoke_all_sessions(user_id: int) -> int:
    return revoke_other_sessions(user_id, keep_session_id=None)


def list_sessions(user_id: int) -> list[dict]:
    rows = db.query(
        "SELECT id, ip, user_agent, created_at, expires_at, revoked, full_shell FROM sessions WHERE user_id = ? ORDER BY id DESC",
        (user_id,),
    )
    now = db.utcnow()
    for row in rows:
        exp = db.parse_iso(row["expires_at"])
        row["active"] = bool(not row["revoked"] and exp and exp > now)
    return rows


def set_full_shell(session_id: int, enabled: bool) -> None:
    db.execute("UPDATE sessions SET full_shell = ? WHERE id = ?", (1 if enabled else 0, session_id))


def cleanup_expired_sessions() -> int:
    cutoff = db.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    cur = db.connect()
    try:
        n = cur.execute("UPDATE sessions SET revoked = 1 WHERE revoked = 0 AND expires_at <= ?", (cutoff,)).rowcount
        cur.commit()
        return int(n)
    finally:
        cur.close()


# --------------------------------------------------------------------------
# CSRF untuk form (login) — HMAC stateless
# --------------------------------------------------------------------------
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _csrf_key() -> bytes:
    return crypto.derive_key("csrf-form-v1")


def issue_form_csrf(purpose: str = "login") -> str:
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(12)
    msg = f"{purpose}:{ts}:{nonce}".encode("utf-8")
    sig = hmac.new(_csrf_key(), msg, hashlib.sha256).digest()
    return f"{ts}.{nonce}.{_b64u(sig)}"


def verify_form_csrf(token: str | None, purpose: str = "login", max_age: int = 3600) -> bool:
    if not token:
        return False
    parts = token.split(".")
    if len(parts) != 3:
        return False
    ts_s, nonce, sig_s = parts
    try:
        ts = int(ts_s)
    except ValueError:
        return False
    if abs(int(time.time()) - ts) > max_age:
        return False
    expected = hmac.new(_csrf_key(), f"{purpose}:{ts_s}:{nonce}".encode("utf-8"), hashlib.sha256).digest()
    try:
        pad = "=" * (-len(sig_s) % 4)
        given = base64.urlsafe_b64decode(sig_s + pad)
    except Exception:
        return False
    return hmac.compare_digest(expected, given)


def verify_session_csrf(session: dict | None, header_token: str | None) -> bool:
    if not session or not header_token:
        return False
    return hmac.compare_digest(str(session.get("csrf_token") or ""), str(header_token))


# --------------------------------------------------------------------------
# TOTP 2FA (RFC 6238, tanpa dependency eksternal)
# --------------------------------------------------------------------------
def totp_generate_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def _b32decode(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    s += "=" * (-len(s) % 8)
    return base64.b32decode(s)


def totp_code(secret: str, for_time: float | None = None, step: int = 30, digits: int = 6) -> str:
    counter = int((for_time if for_time is not None else time.time()) // step)
    key = _b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def totp_verify(secret: str, code: str, window: int = 1) -> bool:
    if not secret or not code:
        return False
    code = str(code).strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return False
    now = time.time()
    for delta in range(-window, window + 1):
        try:
            if hmac.compare_digest(totp_code(secret, now + delta * 30), code):
                return True
        except Exception:
            return False
    return False


def totp_uri(secret: str, username: str, issuer: str | None = None) -> str:
    issuer = issuer or config.cfg_get("auth.totp_issuer", "Goods Eye")
    label = urllib.parse.quote(f"{issuer}:{username}")
    params = urllib.parse.urlencode(
        {"secret": secret, "issuer": issuer, "algorithm": "SHA1", "digits": 6, "period": 30}
    )
    return f"otpauth://totp/{label}?{params}"


def totp_setup(user_id: int) -> dict:
    """Buat secret baru (belum aktif sampai dikonfirmasi dengan kode)."""
    row = get_user_row(user_id)
    if not row:
        raise ValueError("User tidak ditemukan.")
    if row.get("totp_enabled"):
        raise ValueError("2FA sudah aktif. Nonaktifkan terlebih dahulu.")
    secret = totp_generate_secret()
    db.execute("UPDATE users SET totp_secret = ?, totp_enabled = 0 WHERE id = ?", (crypto.encrypt_str(secret), user_id))
    return {"secret": secret, "otpauth_uri": totp_uri(secret, row["username"])}


def _stored_totp_secret(user_id: int) -> str | None:
    row = get_user_row(user_id)
    if not row or not row.get("totp_secret"):
        return None
    try:
        return crypto.decrypt_str(row["totp_secret"])
    except crypto.CryptoError:
        return None


def totp_confirm(user_id: int, code: str) -> list[str]:
    """Aktifkan 2FA bila kode benar; return recovery codes (plaintext sekali tampil)."""
    secret = _stored_totp_secret(user_id)
    if not secret:
        raise ValueError("Mulai setup 2FA terlebih dahulu.")
    if not totp_verify(secret, code):
        raise ValueError("Kode 2FA tidak valid.")
    db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (user_id,))
    return _generate_recovery_codes(user_id)


def _generate_recovery_codes(user_id: int) -> list[str]:
    codes = ["-".join([secrets.token_hex(2), secrets.token_hex(2)]) for _ in range(8)]
    hashes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in codes]
    db.execute("UPDATE users SET recovery_codes_enc = ? WHERE id = ?", (crypto.encrypt_json(hashes), user_id))
    return codes


def totp_disable(user_id: int, password: str) -> None:
    row = get_user_row(user_id)
    if not row:
        raise ValueError("User tidak ditemukan.")
    if not verify_password_hash(row["password_hash"], password or ""):
        raise ValueError("Password salah.")
    db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes_enc = NULL WHERE id = ?", (user_id,))


def totp_verify_user(user_id: int, code: str) -> bool:
    row = get_user_row(user_id)
    if not row or not row.get("totp_enabled"):
        return False
    secret = _stored_totp_secret(user_id)
    if not secret:
        return False
    return totp_verify(secret, code)


def verify_recovery_code(user_id: int, code: str) -> bool:
    row = get_user_row(user_id)
    if not row or not row.get("recovery_codes_enc") or not row.get("totp_enabled"):
        return False
    candidate = (code or "").strip().lower()
    if not candidate:
        return False
    try:
        hashes = crypto.decrypt_json(row["recovery_codes_enc"])
    except crypto.CryptoError:
        return False
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()
    if digest in hashes:
        hashes = [h for h in hashes if h != digest]
        db.execute("UPDATE users SET recovery_codes_enc = ? WHERE id = ?", (crypto.encrypt_json(hashes), user_id))
        return True
    return False


def regenerate_recovery_codes(user_id: int, password: str) -> list[str]:
    row = get_user_row(user_id)
    if not row or not row.get("totp_enabled"):
        raise ValueError("2FA belum aktif.")
    if not verify_password_hash(row["password_hash"], password or ""):
        raise ValueError("Password salah.")
    return _generate_recovery_codes(user_id)
