"""Auth Profiles terenkripsi: Bearer, API key, header, cookie, basic, form login, OAuth2 CC."""
from __future__ import annotations

import base64
import json
from typing import Any

from .. import crypto, db

PROFILE_TYPES = ("bearer", "api_key", "header", "cookie", "basic", "form", "oauth2_client")
_TYPE_ALIASES = {
    "static_header": "header",
    "custom": "header",
    "custom_headers": "header",
    "apikey": "api_key",
    "oauth2": "oauth2_client",
    "client_credentials": "oauth2_client",
    "login": "form",
}


class AuthProfileError(ValueError):
    pass


def normalize_type(ptype: str) -> str:
    t = (ptype or "").strip().lower()
    t = _TYPE_ALIASES.get(t, t)
    if t not in PROFILE_TYPES:
        raise AuthProfileError(f"tipe auth profile tidak didukung: {ptype} (pilih: {', '.join(PROFILE_TYPES)})")
    return t


def _build_columns(ptype: str, config: dict[str, Any]) -> dict[str, Any]:
    """Ubah config tingkat-tinggi menjadi kolom DB terenkripsi."""
    cfg = dict(config or {})
    headers: dict[str, str] = {}
    cookies: dict[str, str] = {}
    token: dict[str, Any] = {}
    flow: dict[str, Any] = {}

    def _s(v: Any) -> str:
        return "" if v is None else str(v)

    if ptype == "bearer":
        value = _s(cfg.get("token") or cfg.get("value") or cfg.get("bearer"))
        if not value:
            raise AuthProfileError("bearer membutuhkan token")
        header = _s(cfg.get("header") or "Authorization")
        prefix = _s(cfg.get("prefix") if cfg.get("prefix") is not None else "Bearer ")
        headers[header] = (prefix + value).strip() if prefix else value
    elif ptype == "api_key":
        value = _s(cfg.get("value") or cfg.get("key") or cfg.get("token"))
        if not value:
            raise AuthProfileError("api_key membutuhkan value")
        header = _s(cfg.get("header") or "X-API-Key")
        headers[header] = value
        if cfg.get("query_param"):
            flow["query_param"] = _s(cfg["query_param"])
    elif ptype == "header":
        raw = cfg.get("headers")
        if isinstance(raw, dict):
            headers = {str(k): _s(v) for k, v in raw.items() if str(k).strip()}
        elif cfg.get("name"):
            headers[str(cfg["name"])] = _s(cfg.get("value"))
        else:
            # dukung format "Header: value" per baris
            for line in _s(cfg.get("raw") or "").splitlines():
                if ":" in line:
                    k, _, v = line.partition(":")
                    headers[k.strip()] = v.strip()
        if not headers:
            raise AuthProfileError("header membutuhkan minimal satu header")
    elif ptype == "cookie":
        raw = cfg.get("cookies")
        if isinstance(raw, dict):
            cookies = {str(k): _s(v) for k, v in raw.items() if str(k).strip()}
        elif cfg.get("raw"):
            for part in _s(cfg["raw"]).split(";"):
                if "=" in part:
                    k, _, v = part.partition("=")
                    cookies[k.strip()] = v.strip()
        if not cookies:
            raise AuthProfileError("cookie membutuhkan minimal satu cookie")
    elif ptype == "basic":
        user = _s(cfg.get("username") or cfg.get("user"))
        password = _s(cfg.get("password"))
        if not user:
            raise AuthProfileError("basic membutuhkan username")
        token = {"username": user, "password": password}
    elif ptype == "form":
        login_url = _s(cfg.get("login_url") or cfg.get("url"))
        username = _s(cfg.get("username"))
        password = _s(cfg.get("password"))
        if not login_url or not username or password == "":
            raise AuthProfileError("form login membutuhkan login_url, username, password")
        flow = {
            "login_url": login_url,
            "username_field": _s(cfg.get("username_field") or "username"),
            "password_field": _s(cfg.get("password_field") or "password"),
            "extra_fields": cfg.get("extra_fields") if isinstance(cfg.get("extra_fields"), dict) else {},
            "token_field": _s(cfg.get("token_field") or ""),
            "token_header": _s(cfg.get("token_header") or "Authorization"),
            "token_prefix": _s(cfg.get("token_prefix") if cfg.get("token_prefix") is not None else "Bearer "),
            "method": _s(cfg.get("method") or "POST").upper(),
            "content_type": _s(cfg.get("content_type") or "form"),
            "fail_text": _s(cfg.get("fail_text") or ""),
        }
        if cfg.get("login_path_hint"):
            flow["login_path_hint"] = _s(cfg["login_path_hint"])
        token = {"username": username, "password": password}
    elif ptype == "oauth2_client":
        token_url = _s(cfg.get("token_url") or cfg.get("url"))
        client_id = _s(cfg.get("client_id"))
        client_secret = _s(cfg.get("client_secret"))
        if not token_url or not client_id or client_secret == "":
            raise AuthProfileError("oauth2_client membutuhkan token_url, client_id, client_secret")
        flow = {
            "token_url": token_url,
            "scope": _s(cfg.get("scope") or ""),
            "token_header": _s(cfg.get("token_header") or "Authorization"),
            "token_prefix": _s(cfg.get("token_prefix") if cfg.get("token_prefix") is not None else "Bearer "),
            "client_auth": _s(cfg.get("client_auth") or "body"),  # body | basic
        }
        token = {"client_id": client_id, "client_secret": client_secret}

    return {
        "headers_enc": crypto.encrypt_json(headers) if headers else None,
        "cookies_enc": crypto.encrypt_json(cookies) if cookies else None,
        "token_enc": crypto.encrypt_json(token) if token else None,
        "login_flow_json": json.dumps(flow, ensure_ascii=False) if flow else None,
    }


def _decrypt_opt(token: str | None, default):
    if not token:
        return default
    try:
        return crypto.decrypt_json(token)
    except crypto.CryptoError:
        return default


def _row_to_model(row: dict) -> dict:
    flow = db.loads(row.get("login_flow_json"), {}) or {}
    return {
        "id": row["id"],
        "name": row["name"],
        "type": row["type"],
        "headers": _decrypt_opt(row.get("headers_enc"), {}) or {},
        "cookies": _decrypt_opt(row.get("cookies_enc"), {}) or {},
        "token": _decrypt_opt(row.get("token_enc"), {}) or {},
        "flow": flow,
        "created_at": row.get("created_at"),
        "updated_at": row.get("updated_at"),
    }


def save_profile(name: str, ptype: str, config: dict[str, Any]) -> int:
    name = (name or "").strip()
    if not name or any(c.isspace() for c in name):
        raise AuthProfileError("nama auth profile tidak valid")
    ptype = normalize_type(ptype)
    cols = _build_columns(ptype, config)
    now = db.now_iso()
    existing = db.query_one("SELECT id FROM auth_profiles WHERE name = ?", (name,))
    if existing:
        db.execute(
            "UPDATE auth_profiles SET type=?, headers_enc=?, cookies_enc=?, token_enc=?, login_flow_json=?, updated_at=? WHERE id=?",
            (ptype, cols["headers_enc"], cols["cookies_enc"], cols["token_enc"], cols["login_flow_json"], now, existing["id"]),
        )
        return int(existing["id"])
    return db.execute(
        "INSERT INTO auth_profiles(name, type, headers_enc, cookies_enc, token_enc, login_flow_json, created_at, updated_at) "
        "VALUES(?,?,?,?,?,?,?,?)",
        (name, ptype, cols["headers_enc"], cols["cookies_enc"], cols["token_enc"], cols["login_flow_json"], now, now),
    )


def load_profile(name: str) -> dict | None:
    row = db.query_one("SELECT * FROM auth_profiles WHERE name = ?", ((name or "").strip(),))
    return _row_to_model(row) if row else None


def get_profile(profile_id: int) -> dict | None:
    row = db.query_one("SELECT * FROM auth_profiles WHERE id = ?", (profile_id,))
    return _row_to_model(row) if row else None


def delete_profile(name: str) -> bool:
    row = db.query_one("SELECT id FROM auth_profiles WHERE name = ?", ((name or "").strip(),))
    if not row:
        return False
    db.execute("DELETE FROM auth_profiles WHERE id = ?", (row["id"],))
    return True


def _mask_value(value: str) -> str:
    return crypto.mask(value, 3)


def public_view(profile: dict) -> dict:
    headers = {k: _mask_value(v) for k, v in (profile.get("headers") or {}).items()}
    cookies = {k: "•••" for k in (profile.get("cookies") or {}).keys()}
    token_keys = sorted((profile.get("token") or {}).keys())
    return {
        "id": profile.get("id"),
        "name": profile.get("name"),
        "type": profile.get("type"),
        "headers": headers,
        "cookies": cookies,
        "token_fields": token_keys,
        "flow": profile.get("flow") or {},
        "created_at": profile.get("created_at"),
        "updated_at": profile.get("updated_at"),
    }


def list_profiles_public() -> list[dict]:
    rows = db.query("SELECT * FROM auth_profiles ORDER BY name")
    return [public_view(_row_to_model(r)) for r in rows]


def basic_header(profile: dict) -> str:
    token = profile.get("token") or {}
    raw = f"{token.get('username','')}:{token.get('password','')}".encode("utf-8")
    return "Basic " + base64.b64encode(raw).decode("ascii")


def is_dynamic(profile: dict | None) -> bool:
    return bool(profile and profile.get("type") in ("form", "oauth2_client"))
