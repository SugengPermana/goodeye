"""API JSON Goods Eye untuk panel web/PWA.

Semua endpoint di bawah ``/api`` terlindungi session cookie + CSRF token
(header ``X-CSRF-Token`` untuk method yang mengubah data). Modul ini hanya
lapisan HTTP tipis: logika inti tetap di ``core`` dan ``modules``.
"""
from __future__ import annotations

import base64
import binascii
import copy
import json
import re
import time
from datetime import date, datetime, timezone
from typing import Any
from urllib.parse import urlparse, urlunparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from .. import __version__, auth, config, crypto, db
from ..core import authprofiles as authprofiles_mod
from ..core import diff as diff_mod
from ..core import engine as engine_mod
from ..core import findings as findings_mod
from ..core import oob as oob_mod
from ..core import profiles as profiles_mod
from ..core import scope as scope_mod
from ..core import settings as settings_mod
from ..core import wordlist as wordlist_mod
from ..core.http import HttpClient, plain_client
from ..core.jobs import manager
from ..core.logger import audit
from ..modules.monitor import alerts as alerts_mod
from ..modules.monitor import scheduler as scheduler_mod
from ..modules.osint import intel as intel_mod
from ..modules.osint import nik as nik_mod
from ..modules.report import report as report_mod
from ..modules.source import scan_repo as scan_repo_mod
from ..modules.utils import encoders as encoders_mod
from ..modules.utils import hash_tools as hash_mod
from ..modules.utils import login_tester as login_tester_mod
from ..modules.utils import payloads as payloads_mod
from ..plugins.loader import get_store as get_template_store
from . import routes_ws
from .routes_auth import SESSION_COOKIE, clear_session_cookie, client_ip

router = APIRouter(prefix="/api")

MAX_NIK_ITEMS = 5000
MAX_JSON_BODY = 2 * 1024 * 1024
MAX_REPEATER_BODY = 200_000
MAX_REPEATER_RESPONSE = 200_000

API_APP_NAME = "Goods Eye"
BRAND_LINE = "Goods Eye · Developed by Geng"
UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


# ---------------------------------------------------------------------------
# Dependency: session + CSRF
# ---------------------------------------------------------------------------
def _session_from_request(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        return auth.lookup_session(token)
    except Exception:  # noqa: BLE001
        return None


async def api_guard(request: Request) -> dict:
    session = _session_from_request(request)
    if session is None:
        raise HTTPException(status_code=401, detail="Sesi tidak valid atau sudah berakhir. Silakan login kembali.")
    if request.method.upper() in UNSAFE_METHODS:
        header_token = request.headers.get("x-csrf-token")
        if not auth.verify_session_csrf(session, header_token):
            raise HTTPException(status_code=403, detail="CSRF token tidak valid. Muat ulang halaman.")
    request.state.session = session
    return session


async def _json_body(request: Request) -> dict[str, Any]:
    try:
        raw = await request.body()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Gagal membaca body: {exc}") from exc
    if len(raw) > MAX_JSON_BODY:
        raise HTTPException(status_code=413, detail="Body JSON terlalu besar.")
    if not raw:
        return {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="Body harus berupa JSON yang valid.") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Body JSON harus berupa objek.")
    return data


def _audit(request: Request, action: str, detail: str = "") -> None:
    session = getattr(request.state, "session", None) or {}
    uid = session.get("user_id")
    try:
        audit(int(uid) if uid is not None else None, action, detail, client_ip(request))
    except Exception:  # noqa: BLE001
        pass


def _int_value(value: Any, name: str, *, default: int | None = None, low: int | None = None, high: int | None = None) -> int:
    if value is None or value == "":
        if default is None:
            raise ValueError(f"{name} wajib diisi.")
        return int(default)
    try:
        num = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} harus berupa angka bulat.") from exc
    if low is not None and num < low:
        num = low
    if high is not None and num > high:
        num = high
    return num


def _clamp(value: Any, default: int, low: int, high: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        num = int(default)
    return max(low, min(high, num))


def _parse_ref_date(value: Any) -> date | None:
    if value in (None, ""):
        return None
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(str(value).strip()[:10])
    except ValueError as exc:
        raise ValueError("reference_date harus berformat YYYY-MM-DD.") from exc


# ---------------------------------------------------------------------------
# Scan helpers
# ---------------------------------------------------------------------------
def _scan_public(row: dict[str, Any] | None, *, include_nik_result: bool = False) -> dict[str, Any] | None:
    if not row:
        return None
    out = dict(row)
    opts = out.get("options")
    if opts is None and "options_json" in out:
        opts = db.loads(out.get("options_json"), {})
    if not isinstance(opts, dict):
        opts = {}
    opts = dict(opts)
    nik_result = opts.pop("_nik_result", None)
    out.pop("options_json", None)
    out["options"] = opts
    out["has_nik_result"] = nik_result is not None
    if include_nik_result and nik_result is not None:
        out["nik_result"] = nik_result
    job = manager.get(int(out.get("id") or 0))
    if job is not None:
        out["live"] = job.status in ("queued", "running")
        out["findings_count"] = int(job.findings_count)
        out["assets_count"] = int(job.assets_count)
    else:
        out["live"] = False
        out.setdefault("findings_count", 0)
        out.setdefault("assets_count", 0)
    return out


def _list_scans(
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    profile: str | None = None,
    engagement: str | None = None,
    q: str | None = None,
) -> tuple[list[dict[str, Any]], int]:
    where: list[str] = []
    params: list[Any] = []
    if status:
        where.append("s.status = ?")
        params.append(status.strip().lower())
    if profile:
        where.append("s.profile = ?")
        params.append(profile.strip().lower())
    if engagement:
        where.append("s.engagement = ?")
        params.append(engagement.strip())
    if q:
        like = f"%{q.strip()}%"
        where.append("(s.target LIKE ? OR s.profile LIKE ? OR s.engagement LIKE ? OR s.error LIKE ?)")
        params.extend([like, like, like, like])
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total_row = db.query_one(f"SELECT COUNT(*) AS n FROM scans s{clause}", params)
    total = int((total_row or {}).get("n") or 0)
    rows = db.query(
        "SELECT s.*, "
        "(SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS findings_count, "
        "(SELECT COUNT(*) FROM assets a WHERE a.scan_id = s.id) AS assets_count "
        f"FROM scans s{clause} ORDER BY s.id DESC LIMIT ? OFFSET ?",
        [*params, int(limit), int(offset)],
    )
    return [_scan_public(r) or {} for r in rows], total


def _scan_exists(scan_id: int) -> dict[str, Any] | None:
    return db.query_one("SELECT * FROM scans WHERE id = ?", (int(scan_id),))


def _load_scan_detail(scan_id: int) -> dict[str, Any] | None:
    row = manager.scan_row(int(scan_id))
    if not row:
        return None
    return _scan_public(row, include_nik_result=True)


def _like(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


# ---------------------------------------------------------------------------
# NIK helpers
# ---------------------------------------------------------------------------
def _nik_add_item(items: list[dict[str, str]], raw: Any) -> None:
    if raw is None:
        return
    if isinstance(raw, str):
        if "\n" in raw or "\r" in raw:
            for nk, nm in nik_mod.parse_nik_text(raw):
                items.append({"nik": nk, "name": nm})
            return
        nk, nm = nik_mod.parse_input_item(raw)
    elif isinstance(raw, dict):
        nk, nm = nik_mod.parse_input_item(raw)
    elif isinstance(raw, (list, tuple)):
        nk = str(raw[0]).strip() if len(raw) > 0 and raw[0] is not None else ""
        nm = str(raw[1]).strip() if len(raw) > 1 and raw[1] is not None else ""
    else:
        nk, nm = nik_mod.parse_input_item(str(raw))
    if nk or nm:
        items.append({"nik": nk, "name": nm})


def _nik_items_from_payload(data: dict[str, Any]) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    raw: Any = None
    for key in ("nik_items", "items", "text", "niks"):
        value = data.get(key)
        if value not in (None, "", [], ()):
            raw = value
            break
    if raw is None and data.get("nik") not in (None, ""):
        raw = {"nik": data.get("nik"), "name": data.get("name") or data.get("nama") or ""}
    if isinstance(raw, str):
        if "\n" in raw or "\r" in raw or ";" in raw:
            text = raw.replace(";", "\n")
            for nk, nm in nik_mod.parse_nik_text(text):
                items.append({"nik": nk, "name": nm})
        else:
            _nik_add_item(items, raw)
    elif isinstance(raw, dict):
        _nik_add_item(items, raw)
    elif isinstance(raw, (list, tuple)):
        for entry in raw:
            _nik_add_item(items, entry)
    elif raw is not None:
        _nik_add_item(items, str(raw))
    # buang entri benar-benar kosong
    clean = [it for it in items if str(it.get("nik") or "").strip() or str(it.get("name") or "").strip()]
    if len(clean) > MAX_NIK_ITEMS:
        raise ValueError(f"Maksimal {MAX_NIK_ITEMS} entri NIK per permintaan (diberikan {len(clean)}).")
    return clean


def _nik_export_response(fmt: str, batch: dict[str, Any]) -> Response:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    if fmt == "csv":
        content = nik_mod.export_csv(batch.get("results") or [])
        media = "text/csv; charset=utf-8"
        filename = f"goodseye-nik-{stamp}.csv"
    else:
        content = nik_mod.export_json(batch)
        media = "application/json; charset=utf-8"
        filename = f"goodseye-nik-{stamp}.json"
    return Response(
        content=content.encode("utf-8"),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# Settings helpers
# ---------------------------------------------------------------------------
def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _mask_proxy(proxy: str) -> str:
    raw = str(proxy or "").strip()
    if not raw:
        return ""
    return re.sub(r"(://[^:/@\s]+):[^@\s]*@", r"\1:***@", raw)


def _settings_scan_public() -> dict[str, Any]:
    scan = copy.deepcopy(config.scan_defaults())
    proxy = str(scan.get("proxy") or "")
    scan["proxy"] = _mask_proxy(proxy) if proxy else ""
    scan["proxy_configured"] = bool(proxy)
    return scan


def _settings_payload() -> dict[str, Any]:
    cfg = config.load_config()
    return {
        "scan": _settings_scan_public(),
        "server": copy.deepcopy(cfg.get("server") or {}),
        "auth": copy.deepcopy(cfg.get("auth") or {}),
        "oob": settings_mod.get_oob_config(),
        "integrations": settings_mod.public_integrations(),
        "wordlists": wordlist_mod.available_wordlists(),
    }


_SCAN_INT_RANGES: dict[str, tuple[int, int]] = {
    "concurrency": (1, 50),
    "retries": (0, 5),
    "max_pages": (1, 500),
    "max_depth": (0, 6),
    "max_requests": (10, 50000),
    "max_template_requests": (1, 5000),
    "port_concurrency": (1, 1000),
    "wordlist_limit": (1, 5000),
}
_SCAN_FLOAT_RANGES: dict[str, tuple[float, float]] = {
    "delay": (0.0, 10.0),
    "jitter": (0.0, 5.0),
    "timeout": (1.0, 120.0),
    "port_timeout": (0.2, 10.0),
}
_SCAN_BOOLS = {"verify_tls", "allow_intrusive_templates"}
_SCAN_STRINGS = {"user_agent": 300, "ports": 160}
_SCAN_KEYS = set(_SCAN_INT_RANGES) | set(_SCAN_FLOAT_RANGES) | _SCAN_BOOLS | set(_SCAN_STRINGS) | {"proxy"}


def _apply_scan_settings(updates: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(updates, dict):
        raise ValueError("Body harus berupa objek pengaturan scan.")
    unknown = [k for k in updates if k not in _SCAN_KEYS]
    if unknown:
        raise ValueError(f"Opsi scan tidak dikenal: {', '.join(sorted(unknown))}")
    cfg = config.load_config()
    scan = dict(cfg.get("scan") or {})
    for key, raw in updates.items():
        if key == "proxy":
            if raw is None:
                continue
            val = str(raw).strip()
            if "***" in val or val.startswith("•"):
                continue  # nilai bertopeng berarti tidak diubah
            if val and not re.match(r"^(https?|socks5h?)://", val, re.I):
                raise ValueError("Proxy harus berupa URL http(s):// atau socks5(h)://.")
            if len(val) > 500:
                raise ValueError("Proxy terlalu panjang.")
            scan["proxy"] = val
            continue
        if key in _SCAN_INT_RANGES:
            if isinstance(raw, bool):
                raise ValueError(f"{key} harus berupa angka.")
            try:
                num = int(raw)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{key} harus berupa angka bulat.") from exc
            low, high = _SCAN_INT_RANGES[key]
            if not (low <= num <= high):
                raise ValueError(f"{key} harus di antara {low} dan {high}.")
            scan[key] = num
        elif key in _SCAN_FLOAT_RANGES:
            if isinstance(raw, bool):
                raise ValueError(f"{key} harus berupa angka.")
            try:
                num_f = float(raw)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{key} harus berupa angka.") from exc
            low, high = _SCAN_FLOAT_RANGES[key]
            if not (low <= num_f <= high):
                raise ValueError(f"{key} harus di antara {low} dan {high}.")
            scan[key] = num_f
        elif key in _SCAN_BOOLS:
            scan[key] = _truthy(raw)
        else:
            val = str(raw if raw is not None else "").strip()
            max_len = _SCAN_STRINGS[key]
            if not val:
                raise ValueError(f"{key} tidak boleh kosong.")
            if len(val) > max_len:
                raise ValueError(f"{key} maksimal {max_len} karakter.")
            scan[key] = val
    cfg["scan"] = scan
    config.save_config(cfg)
    return scan


def _apply_oob_settings(updates: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(updates, dict) or not updates:
        raise ValueError("Tidak ada pengaturan OOB yang dikirim.")
    allowed = set(settings_mod.OOB_KEYS)
    unknown = [k for k in updates if k not in allowed]
    if unknown:
        raise ValueError(f"Opsi OOB tidak dikenal: {', '.join(sorted(unknown))}")
    current = settings_mod.get_oob_config()
    patch: dict[str, Any] = {}
    if "provider" in updates:
        provider = str(updates.get("provider") or "").strip()
        if provider not in oob_mod.SUPPORTED_PROVIDERS:
            raise ValueError("provider OOB tidak dikenal (pilih: " + ", ".join(oob_mod.SUPPORTED_PROVIDERS) + ").")
        patch["provider"] = provider
    for key, max_len in (("server", 200), ("self_hosted_url", 500), ("callback_base_url", 500)):
        if key not in updates or updates.get(key) is None:
            continue
        val = str(updates.get(key) or "").strip()
        if len(val) > max_len:
            raise ValueError(f"{key} terlalu panjang.")
        if val:
            candidate = val if "://" in val else "https://" + val
            parsed = urlparse(candidate)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                raise ValueError(f"{key} harus berupa URL http(s) yang valid.")
            if key != "server":
                val = candidate.rstrip("/")
        patch[key] = val
    if "session_ttl_hours" in updates and updates.get("session_ttl_hours") not in (None, ""):
        try:
            ttl = float(updates.get("session_ttl_hours"))
        except (TypeError, ValueError) as exc:
            raise ValueError("session_ttl_hours harus berupa angka.") from exc
        if not (1.0 <= ttl <= 168.0):
            raise ValueError("session_ttl_hours harus di antara 1 dan 168 jam.")
        patch["session_ttl_hours"] = ttl
    merged = {**current, **patch}
    if merged.get("provider") == "interactsh_self" and not str(merged.get("self_hosted_url") or "").strip():
        raise ValueError("Provider self-hosted memerlukan self_hosted_url.")
    if merged.get("provider") == "webhook" and not str(merged.get("callback_base_url") or "").strip():
        raise ValueError("Provider webhook memerlukan callback_base_url (URL publik panel ini).")
    return settings_mod.set_oob_config(patch)


# ---------------------------------------------------------------------------
# Bootstrap / dashboard
# ---------------------------------------------------------------------------
@router.get("/bootstrap")
async def api_bootstrap(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    user = auth.get_user_row(int(session["user_id"])) or {}
    try:
        idle = float(config.cfg_get("terminal.idle_timeout_seconds", 900) or 900)
    except (TypeError, ValueError):
        idle = 900.0
    wordlists = wordlist_mod.available_wordlists()
    return {
        "ok": True,
        "app": {
            "name": API_APP_NAME,
            "version": __version__,
            "brand_line": BRAND_LINE,
            "year": db.utcnow().year,
        },
        "user": {
            "id": user.get("id"),
            "username": user.get("username") or session.get("username"),
            "totp_enabled": bool(user.get("totp_enabled")),
            "last_login": user.get("last_login"),
            "created_at": user.get("created_at"),
        },
        "session": {
            "id": int(session["id"]),
            "full_shell": bool(session.get("full_shell")),
            "created_at": session.get("created_at"),
            "expires_at": session.get("expires_at"),
            "ip": session.get("ip"),
        },
        "csrf_token": session.get("csrf_token"),
        "profiles": profiles_mod.list_profiles(),
        "scan_defaults": _settings_scan_public(),
        "terminal": {
            "safe": True,
            "full": bool(routes_ws.POSIX_SHELL_AVAILABLE),
            "full_shell": bool(session.get("full_shell")),
            "idle_timeout_seconds": idle,
        },
        "active_scans": [_scan_public(j) or {} for j in manager.list_live()],
        "nik": {
            "disclaimer": nik_mod.DISCLAIMER,
            "regions": nik_mod.wilayah_stats(),
            "max_items": MAX_NIK_ITEMS,
        },
        "wordlists": wordlists,
        "password_min_length": auth.PASSWORD_MIN_LENGTH,
        "oob": settings_mod.get_oob_config(),
    }


@router.get("/dashboard")
async def api_dashboard(session: dict = Depends(api_guard)) -> dict[str, Any]:
    total_scans = int((db.query_one("SELECT COUNT(*) AS n FROM scans") or {}).get("n") or 0)
    total_findings = int((db.query_one("SELECT COUNT(*) AS n FROM findings") or {}).get("n") or 0)
    total_assets = int((db.query_one("SELECT COUNT(*) AS n FROM assets") or {}).get("n") or 0)
    status_counts = {r["status"]: int(r["n"]) for r in db.query("SELECT status, COUNT(*) AS n FROM scans GROUP BY status")}
    severity_counts = {s: 0 for s in findings_mod.SEVERITIES}
    for row in db.query("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"):
        sev = findings_mod.normalize_severity(row.get("severity"))
        severity_counts[sev] = severity_counts.get(sev, 0) + int(row.get("n") or 0)
    asset_kinds = [
        {"kind": r["kind"] or "asset", "count": int(r["n"])}
        for r in db.query("SELECT kind, COUNT(*) AS n FROM assets GROUP BY kind ORDER BY n DESC LIMIT 8")
    ]
    recent_scans, _ = _list_scans(limit=8, offset=0)
    recent_findings = findings_mod.list_findings(limit=8)
    try:
        sched = scheduler_mod.scheduler_status()
    except Exception as exc:  # noqa: BLE001
        sched = {"running": False, "error": str(exc)}
    return {
        "ok": True,
        "stats": {
            "scans": total_scans,
            "findings": total_findings,
            "assets": total_assets,
            "active": len(manager.list_live()),
            "by_status": status_counts,
            "by_severity": severity_counts,
            "asset_kinds": asset_kinds,
        },
        "recent_scans": recent_scans,
        "recent_findings": recent_findings,
        "live": [_scan_public(j) or {} for j in manager.list_live()],
        "scheduler": sched,
    }


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------
_TOP_LEVEL_OPTION_KEYS = (
    "delay", "timeout", "jitter", "retries", "concurrency", "max_requests",
    "auth_profile", "allow_intrusive", "allow_write", "blind",
)
_FORBIDDEN_OPTION_KEYS = {"_nik_result", "nik_items", "items", "text", "nik", "name", "nama"}


def _normalize_scope_tokens(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        return [t.strip() for t in re.split(r"[,\n]", raw) if t.strip()]
    if isinstance(raw, (list, tuple)):
        out: list[str] = []
        for item in raw:
            if item is None:
                continue
            out.extend(t.strip() for t in str(item).split(",") if t.strip())
        return out
    return [str(raw).strip()] if str(raw).strip() else []


def _pick_scan_options(payload: dict[str, Any]) -> dict[str, Any]:
    src = payload.get("options")
    options: dict[str, Any] = copy.deepcopy(src) if isinstance(src, dict) else {}
    for key in _FORBIDDEN_OPTION_KEYS:
        options.pop(key, None)
    for key in _TOP_LEVEL_OPTION_KEYS:
        if key in payload and payload[key] is not None:
            options[key] = payload[key]
    for key in list(options.keys()):
        if key in _FORBIDDEN_OPTION_KEYS:
            options.pop(key, None)
    # validasi ringan opsi numerik yang dikenal engine
    for key in ("delay", "jitter"):
        if key in options and options[key] not in (None, ""):
            try:
                val = float(options[key])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"opsi {key} harus berupa angka.") from exc
            if val < 0:
                raise ValueError(f"opsi {key} tidak boleh negatif.")
            options[key] = val
    for key in ("timeout",):
        if key in options and options[key] not in (None, ""):
            try:
                val = float(options[key])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"opsi {key} harus berupa angka.") from exc
            if val <= 0 or val > 120:
                raise ValueError("opsi timeout harus di antara 0 dan 120 detik.")
            options[key] = val
    for key in ("retries", "concurrency", "max_requests"):
        if key in options and options[key] not in (None, ""):
            try:
                num = int(options[key])
            except (TypeError, ValueError) as exc:
                raise ValueError(f"opsi {key} harus berupa angka bulat.") from exc
            if num < 0:
                raise ValueError(f"opsi {key} tidak boleh negatif.")
            options[key] = num
    for key in ("allow_intrusive", "allow_write", "blind"):
        if key in options:
            options[key] = _truthy(options[key])
    if "auth_profile" in options and options["auth_profile"] is not None:
        name = str(options["auth_profile"]).strip()
        if name and authprofiles_mod.load_profile(name) is None:
            raise ValueError(f"auth profile '{name}' tidak ditemukan.")
        options["auth_profile"] = name
    try:
        encoded = json.dumps(options, ensure_ascii=False, default=str)
    except (TypeError, ValueError) as exc:
        raise ValueError("Opsi scan tidak dapat diserialisasi.") from exc
    if len(encoded.encode("utf-8")) > 64 * 1024:
        raise ValueError("Opsi scan terlalu besar (maks 64 KB).")
    return options


@router.get("/scans")
async def api_scans_list(
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    profile: str | None = None,
    engagement: str | None = None,
    q: str | None = None,
    session: dict = Depends(api_guard),
) -> dict[str, Any]:
    lim = _clamp(limit, 50, 1, 200)
    off = _clamp(offset, 0, 0, 1_000_000)
    items, total = _list_scans(limit=lim, offset=off, status=status or None, profile=profile or None, engagement=engagement or None, q=q or None)
    return {"ok": True, "scans": items, "total": total, "limit": lim, "offset": off}


@router.post("/scans", status_code=201)
async def api_scan_start(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    profile_name = str(data.get("profile") or "bugbounty-default").strip().lower()
    profile = profiles_mod.get_profile(profile_name)
    if profile is None:
        raise ValueError(f"scan profile tidak dikenal: {profile_name}")
    engagement = str(data.get("engagement") or "").strip() or None
    user_id = int(session["user_id"])

    if profile_name == "nik-scan" or profile.get("offline"):
        items = _nik_items_from_payload(data)
        if not items:
            raise ValueError("Tidak ada NIK yang diberikan. Isi minimal satu NIK (atau unggah CSV/teks).")
        target = str(data.get("target") or "").strip() or f"NIK ×{len(items)}"
        options = {"source": "web", "nik_items": items}
        job = await manager.submit(
            kind="scan", target=target, profile="nik-scan", engagement=None, user_id=user_id, options=options,
        )
        _audit(request, "scan.create", f"scan={job.id} profile=nik-scan items={len(items)}")
        return JSONResponse(status_code=201, content={"ok": True, "id": job.id, "scan": _scan_public(manager.snapshot(job))})

    target = str(data.get("target") or "").strip()
    if not target:
        raise ValueError("Target wajib diisi.")
    if len(target) > 2000:
        raise ValueError("Target terlalu panjang.")
    options = _pick_scan_options(data)
    options.setdefault("source", "web")
    scope_tokens = _normalize_scope_tokens(data.get("scope"))
    guard = engine_mod._build_guard(engagement, scope_tokens)  # noqa: SLF001 — scope guard yang sama dengan engine
    allowed, reason = guard.check(target)
    if not allowed:
        raise scope_mod.ScopeError(reason + ". Tambahkan aturan scope di menu Scope atau sertakan scope eksplisit.")
    job = await manager.submit(
        kind="scan", target=target, profile=profile_name, engagement=engagement, user_id=user_id, options=options,
    )
    _audit(request, "scan.create", f"scan={job.id} profile={profile_name} target={target}")
    return JSONResponse(status_code=201, content={"ok": True, "id": job.id, "scan": _scan_public(manager.snapshot(job))})


@router.get("/scans/{scan_id}")
async def api_scan_detail(scan_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    row = _load_scan_detail(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    return {"ok": True, "scan": row}


@router.get("/scans/{scan_id}/findings")
async def api_scan_findings(
    scan_id: int, severity: str | None = None, limit: int = 1000, session: dict = Depends(api_guard),
) -> dict[str, Any]:
    if not _scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    sev = (severity or "").strip().lower() or None
    if sev and sev not in findings_mod.SEVERITIES:
        raise ValueError("Severity tidak dikenal.")
    items = findings_mod.list_findings(scan_id=scan_id, severity=sev, limit=_clamp(limit, 1000, 1, 5000))
    return {"ok": True, "scan_id": scan_id, "findings": items, "total": len(items)}


@router.get("/scans/{scan_id}/assets")
async def api_scan_assets(scan_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if not _scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    rows = db.query("SELECT * FROM assets WHERE scan_id = ? ORDER BY id LIMIT 5000", (scan_id,))
    assets = []
    for r in rows:
        item = dict(r)
        item["meta"] = db.loads(r.get("meta_json"), {}) or {}
        item.pop("meta_json", None)
        assets.append(item)
    return {"ok": True, "scan_id": scan_id, "assets": assets, "total": len(assets)}


@router.get("/scans/{scan_id}/logs")
async def api_scan_logs(scan_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    row = _scan_exists(scan_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    job = manager.get(scan_id)
    return {
        "ok": True,
        "scan_id": scan_id,
        "lines": list(job.logs) if job is not None else [],
        "status": job.status if job is not None else row.get("status"),
        "live": bool(job is not None and job.status in ("queued", "running")),
    }


@router.post("/scans/{scan_id}/cancel")
async def api_scan_cancel(request: Request, scan_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if not _scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    cancelled = await manager.cancel(scan_id)
    if not cancelled:
        raise HTTPException(status_code=409, detail="Scan tidak sedang berjalan atau sudah selesai.")
    _audit(request, "scan.cancel", f"scan={scan_id}")
    return {"ok": True, "scan_id": scan_id, "cancelled": True}


# ---------------------------------------------------------------------------
# Findings & assets
# ---------------------------------------------------------------------------
@router.get("/findings")
async def api_findings(
    scan_id: int | None = None,
    severity: str | None = None,
    q: str | None = None,
    limit: int = 50,
    offset: int = 0,
    session: dict = Depends(api_guard),
) -> dict[str, Any]:
    lim = _clamp(limit, 50, 1, 500)
    off = _clamp(offset, 0, 0, 1_000_000)
    sev = (severity or "").strip().lower() or None
    if sev and sev not in findings_mod.SEVERITIES:
        raise ValueError("Severity tidak dikenal.")
    base_where: list[str] = []
    base_params: list[Any] = []
    if scan_id is not None:
        base_where.append("scan_id = ?")
        base_params.append(int(scan_id))
    if q and q.strip():
        like = _like(q.strip())
        base_where.append("(name LIKE ? ESCAPE '\\' OR evidence LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\' OR module LIKE ? ESCAPE '\\' OR cwe LIKE ? ESCAPE '\\')")
        base_params.extend([like, like, like, like, like])
    by_severity = {s: 0 for s in findings_mod.SEVERITIES}
    for row in db.query(
        "SELECT severity, COUNT(*) AS n FROM findings" + ((" WHERE " + " AND ".join(base_where)) if base_where else "") + " GROUP BY severity",
        base_params,
    ):
        key = findings_mod.normalize_severity(row.get("severity"))
        by_severity[key] = by_severity.get(key, 0) + int(row.get("n") or 0)

    where = list(base_where)
    params = list(base_params)
    if sev:
        where.append("severity = ?")
        params.append(sev)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int((db.query_one(f"SELECT COUNT(*) AS n FROM findings{clause}", params) or {}).get("n") or 0)
    rows = db.query(
        f"SELECT * FROM findings{clause} ORDER BY CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC, id DESC LIMIT ? OFFSET ?",
        [*params, lim, off],
    )
    for r in rows:
        r["severity_rank"] = findings_mod.severity_rank(r.get("severity"))
    return {"ok": True, "findings": rows, "total": total, "limit": lim, "offset": off, "by_severity": by_severity}


@router.get("/assets")
async def api_assets(
    scan_id: int | None = None,
    kind: str | None = None,
    q: str | None = None,
    limit: int = 100,
    offset: int = 0,
    session: dict = Depends(api_guard),
) -> dict[str, Any]:
    lim = _clamp(limit, 100, 1, 1000)
    off = _clamp(offset, 0, 0, 1_000_000)
    where: list[str] = []
    params: list[Any] = []
    if scan_id is not None:
        where.append("scan_id = ?")
        params.append(int(scan_id))
    if kind and kind.strip():
        where.append("kind = ?")
        params.append(kind.strip().lower())
    if q and q.strip():
        like = _like(q.strip())
        where.append("(value LIKE ? ESCAPE '\\' OR meta_json LIKE ? ESCAPE '\\')")
        params.extend([like, like])
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int((db.query_one(f"SELECT COUNT(*) AS n FROM assets{clause}", params) or {}).get("n") or 0)
    rows = db.query(f"SELECT * FROM assets{clause} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, lim, off])
    assets = []
    for r in rows:
        item = dict(r)
        item["meta"] = db.loads(r.get("meta_json"), {}) or {}
        item.pop("meta_json", None)
        assets.append(item)
    kinds = [
        {"kind": r["kind"] or "asset", "count": int(r["n"])}
        for r in db.query("SELECT kind, COUNT(*) AS n FROM assets GROUP BY kind ORDER BY n DESC")
    ]
    return {"ok": True, "assets": assets, "total": total, "limit": lim, "offset": off, "kinds": kinds}


# ---------------------------------------------------------------------------
# Scopes
# ---------------------------------------------------------------------------
def _infer_scope_type(target: str) -> str:
    raw = target.strip()
    if raw.startswith("*."):
        return "wildcard"
    if "://" in raw:
        return "url"
    if "/" in raw and scope_mod.is_ip(raw.split("/", 1)[0]):
        return "cidr"
    if scope_mod.is_ip(scope_mod.extract_host(raw)):
        return "ip"
    return "domain"


@router.get("/scopes")
async def api_scopes_list(engagement: str | None = None, session: dict = Depends(api_guard)) -> dict[str, Any]:
    rows = scope_mod.list_scopes(engagement or None)
    out = []
    for r in rows:
        item = dict(r)
        item["engagement"] = item.get("engagement") or ""
        out.append(item)
    engagements = [
        {"engagement": r["engagement"], "count": int(r["n"])}
        for r in db.query("SELECT engagement, COUNT(*) AS n FROM scopes WHERE engagement != '' GROUP BY engagement ORDER BY engagement")
    ]
    return {"ok": True, "scopes": out, "engagements": engagements, "types": list(scope_mod.SCOPE_TYPES)}


@router.post("/scopes", status_code=201)
async def api_scopes_add(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    engagement = str(data.get("engagement") or "").strip()
    target = str(data.get("target") or "").strip()
    if not engagement:
        raise ValueError("Engagement wajib diisi.")
    if len(engagement) > 120:
        raise ValueError("Nama engagement terlalu panjang.")
    if not target:
        raise ValueError("Target scope wajib diisi.")
    kind = str(data.get("type") or "").strip().lower() or _infer_scope_type(target)
    if kind not in scope_mod.SCOPE_TYPES:
        raise ValueError("Tipe scope tidak dikenal (pilih: " + ", ".join(scope_mod.SCOPE_TYPES) + ").")
    rule = scope_mod.add_scope(engagement, target, kind)
    row = db.query_one(
        "SELECT * FROM scopes WHERE engagement = ? AND target = ? AND type = ?", (engagement, rule.target, rule.type)
    )
    _audit(request, "scope.add", f"engagement={engagement} target={rule.target} type={rule.type}")
    return JSONResponse(status_code=201, content={"ok": True, "scope": row})


@router.delete("/scopes/{scope_id}")
async def api_scopes_delete(request: Request, scope_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM scopes WHERE id = ?", (scope_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Scope tidak ditemukan.")
    scope_mod.remove_scope(scope_id)
    _audit(request, "scope.remove", f"engagement={row.get('engagement')} target={row.get('target')}")
    return {"ok": True, "id": scope_id}


# ---------------------------------------------------------------------------
# Auth profiles
# ---------------------------------------------------------------------------
def _auth_profile_public(name: str) -> dict[str, Any] | None:
    for item in authprofiles_mod.list_profiles_public():
        if item.get("name") == name:
            return item
    return None


@router.get("/auth-profiles")
async def api_auth_profiles_list(session: dict = Depends(api_guard)) -> dict[str, Any]:
    return {"ok": True, "profiles": authprofiles_mod.list_profiles_public(), "types": list(authprofiles_mod.PROFILE_TYPES)}


@router.post("/auth-profiles", status_code=201)
async def api_auth_profiles_save(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    name = str(data.get("name") or "").strip()
    ptype = str(data.get("type") or "").strip()
    cfg = data.get("config")
    if not isinstance(cfg, dict):
        raise ValueError("config auth profile harus berupa objek.")
    authprofiles_mod.save_profile(name, ptype, cfg)
    _audit(request, "auth_profile.save", f"name={name} type={ptype}")
    return JSONResponse(status_code=201, content={"ok": True, "profile": _auth_profile_public(name), "name": name})


@router.delete("/auth-profiles/{name}")
async def api_auth_profiles_delete(request: Request, name: str, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if not authprofiles_mod.delete_profile(name):
        raise HTTPException(status_code=404, detail=f"Auth profile '{name}' tidak ditemukan.")
    _audit(request, "auth_profile.delete", f"name={name}")
    return {"ok": True, "name": name}


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
def _strip_template_raw(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for item in items:
        clean = dict(item)
        clean.pop("raw", None)
        out.append(clean)
    return out


@router.get("/templates")
async def api_templates_list(session: dict = Depends(api_guard)) -> dict[str, Any]:
    store = get_template_store()
    items = store.list_templates(include_source=True)
    return {"ok": True, "templates": _strip_template_raw(items), "errors": store.errors(), "count": len(items)}


@router.post("/templates/validate")
async def api_templates_validate(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    text = data.get("text")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Teks template wajib diisi.")
    if len(text.encode("utf-8")) > 512 * 1024:
        raise ValueError("Template terlalu besar (maks 512 KB).")
    ok, errors, tpl = get_template_store().validate_text(text)
    info = None
    if ok and tpl:
        info = {
            "id": tpl.get("id"),
            "name": (tpl.get("info") or {}).get("name"),
            "severity": (tpl.get("info") or {}).get("severity"),
            "tags": (tpl.get("info") or {}).get("tags") or [],
            "requests": len(tpl.get("requests") or []),
        }
    return {"ok": bool(ok), "valid": bool(ok), "errors": errors or [], "template": info}


@router.post("/templates/import", status_code=201)
async def api_templates_import(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    store = get_template_store()
    if data.get("zip_base64"):
        raw_b64 = str(data.get("zip_base64"))
        if "," in raw_b64 and raw_b64.strip().lower().startswith("data:"):
            raw_b64 = raw_b64.split(",", 1)[1]
        if len(raw_b64) > 8 * 1024 * 1024:
            raise ValueError("File zip terlalu besar (maks 5 MB).")
        try:
            blob = base64.b64decode(re.sub(r"\s+", "", raw_b64), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("zip_base64 tidak valid.") from exc
        results = await run_in_threadpool(store.import_zip_bytes, blob)
        imported = sum(1 for r in results if r.get("ok"))
        result: Any = {"results": results, "imported": imported}
    elif data.get("url"):
        url = str(data.get("url") or "").strip()
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError("URL template harus http(s)://.")
        if len(url) > 2000:
            raise ValueError("URL terlalu panjang.")
        result = await run_in_threadpool(store.import_url, url)
    elif data.get("text") is not None:
        text = str(data.get("text") or "")
        if not text.strip():
            raise ValueError("Teks template kosong.")
        if len(text.encode("utf-8")) > 512 * 1024:
            raise ValueError("Template terlalu besar (maks 512 KB).")
        filename = str(data.get("filename") or "template.yaml").strip() or "template.yaml"
        result = await run_in_threadpool(store.import_text, text, filename)
    else:
        raise ValueError("Sertakan text, url, atau zip_base64.")
    _audit(request, "template.import", f"result={json.dumps(result, ensure_ascii=False, default=str)[:300]}")
    return JSONResponse(status_code=201, content={"ok": True, "result": result})


@router.post("/templates/{template_id}/toggle")
async def api_templates_toggle(request: Request, template_id: str, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    if "enabled" not in data:
        raise ValueError("Field enabled wajib diisi.")
    enabled = _truthy(data.get("enabled"))
    if not get_template_store().set_enabled(template_id, enabled):
        raise HTTPException(status_code=404, detail=f"Template '{template_id}' tidak ditemukan.")
    _audit(request, "template.toggle", f"id={template_id} enabled={enabled}")
    return {"ok": True, "id": template_id, "enabled": enabled}


# ---------------------------------------------------------------------------
# OOB
# ---------------------------------------------------------------------------
def _oob() -> oob_mod.OOBManager:
    return oob_mod.OOBManager()


@router.get("/oob/status")
async def api_oob_status(session: dict = Depends(api_guard)) -> dict[str, Any]:
    mgr = _oob()
    st = mgr.status()
    return {"ok": True, "status": st, "config": settings_mod.get_oob_config(), "providers": list(oob_mod.SUPPORTED_PROVIDERS)}


@router.get("/oob/sessions")
async def api_oob_sessions(all: bool = False, limit: int = 50, session: dict = Depends(api_guard)) -> dict[str, Any]:
    lim = _clamp(limit, 50, 1, 200)
    sessions = _oob().list_sessions(include_closed=bool(all), limit=lim)
    return {"ok": True, "sessions": sessions, "include_closed": bool(all)}


@router.get("/oob/interactions")
async def api_oob_interactions(
    session_id: int | None = None, limit: int = 100, session: dict = Depends(api_guard),
) -> dict[str, Any]:
    lim = _clamp(limit, 100, 1, 500)
    items = _oob().list_interactions(session_id=session_id, limit=lim)
    return {"ok": True, "interactions": items, "limit": lim}


@router.post("/oob/test")
async def api_oob_test(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    try:
        result = await _oob().test_callback()
    except oob_mod.OOBError as exc:
        raise ValueError(str(exc)) from exc
    _audit(request, "oob.test", f"provider={result.get('provider')}")
    return {"ok": True, "result": result}


@router.post("/oob/sessions/{session_id}/close")
async def api_oob_close(request: Request, session_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    try:
        closed = await _oob().close_session(session_id)
    except oob_mod.OOBError as exc:
        raise ValueError(str(exc)) from exc
    if not closed:
        raise HTTPException(status_code=404, detail="Sesi OOB tidak ditemukan.")
    _audit(request, "oob.close", f"session={session_id}")
    return {"ok": True, "id": session_id, "closed": True}


# ---------------------------------------------------------------------------
# Diff
# ---------------------------------------------------------------------------
@router.get("/diffs")
async def api_diffs_list(
    engagement: str | None = None, limit: int = 100, session: dict = Depends(api_guard),
) -> dict[str, Any]:
    lim = _clamp(limit, 100, 1, 300)
    stored = diff_mod.list_stored_diffs(engagement or None, limit=lim)
    scans = [
        {
            "scan_id": int(r["scan_id"]),
            "engagement": r.get("engagement") or "",
            "assets": int(r["n"]),
            "created_at": r.get("created_at") or "",
        }
        for r in db.query(
            "SELECT scan_id, MAX(engagement) AS engagement, COUNT(*) AS n, MAX(created_at) AS created_at "
            "FROM asset_snapshots GROUP BY scan_id ORDER BY scan_id DESC LIMIT 100"
        )
    ]
    pair = diff_mod.latest_two_scans(engagement or None)
    return {
        "ok": True,
        "diffs": stored,
        "snapshot_scans": scans,
        "latest_pair": list(pair) if pair else None,
    }


@router.post("/diff")
async def api_diff_compute(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    from_scan = _int_value(data.get("from_scan"), "from_scan", low=1)
    to_scan = _int_value(data.get("to_scan"), "to_scan", low=1)
    if from_scan == to_scan:
        raise ValueError("from_scan dan to_scan harus berbeda.")
    for sid in (from_scan, to_scan):
        row = _scan_exists(sid)
        if not row:
            raise HTTPException(status_code=404, detail=f"Scan #{sid} tidak ditemukan.")
        snap = db.query_one("SELECT 1 AS x FROM asset_snapshots WHERE scan_id = ? LIMIT 1", (sid,))
        if not snap:
            raise ValueError(f"Snapshot aset untuk scan #{sid} belum tersedia.")
    engagement = str(data.get("engagement") or "").strip() or None
    result = diff_mod.diff_scans(from_scan, to_scan, engagement=engagement, save=True)
    return {"ok": True, "diff": result}


@router.post("/diff/report", status_code=201)
async def api_diff_report(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    from_scan = _int_value(data.get("from_scan"), "from_scan", low=1)
    to_scan = _int_value(data.get("to_scan"), "to_scan", low=1)
    fmt = str(data.get("format") or "html").strip().lower()
    if fmt not in ("html", "md", "json"):
        raise ValueError("Format laporan harus html, md, atau json.")
    engagement = str(data.get("engagement") or "").strip() or None
    info = await run_in_threadpool(report_mod.generate_diff_report, engagement, from_scan, to_scan, fmt, save=True)
    info.pop("content", None)
    info.pop("path", None)
    _audit(request, "diff.report", f"from={from_scan} to={to_scan} format={fmt}")
    return JSONResponse(status_code=201, content={"ok": True, "report": info})


# ---------------------------------------------------------------------------
# Monitors
# ---------------------------------------------------------------------------
@router.get("/monitors")
async def api_monitors_list(session: dict = Depends(api_guard)) -> dict[str, Any]:
    return {"ok": True, "monitors": scheduler_mod.list_monitors(), "status": scheduler_mod.scheduler_status()}


@router.get("/monitors/status")
async def api_monitors_status(session: dict = Depends(api_guard)) -> dict[str, Any]:
    return {"ok": True, "status": scheduler_mod.scheduler_status(), "monitors": scheduler_mod.list_monitors()}


@router.post("/monitors/run-due")
async def api_monitors_run_due(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    limit = _clamp(data.get("limit"), 5, 1, 10)
    try:
        wait_timeout = max(5.0, min(45.0, float(data.get("wait_timeout") or 30.0)))
    except (TypeError, ValueError):
        wait_timeout = 30.0
    results = await scheduler_mod.run_due_monitors(limit=limit, wait_timeout=wait_timeout)
    _audit(request, "monitor.run_due", f"count={len(results)}")
    return {"ok": True, "results": results}


@router.post("/monitors", status_code=201)
async def api_monitors_add(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    engagement = str(data.get("engagement") or "").strip()
    if not engagement:
        raise ValueError("Engagement wajib diisi.")
    profile = str(data.get("profile") or scheduler_mod.DEFAULT_PROFILE).strip().lower()
    prof = profiles_mod.get_profile(profile)
    if prof is None or prof.get("offline"):
        raise ValueError(f"profile monitor tidak valid: {profile}")
    target = str(data.get("target") or "").strip() or None
    monitor_id = scheduler_mod.add_monitor(
        engagement,
        target=target,
        profile=profile,
        interval=data.get("interval") or scheduler_mod.DEFAULT_INTERVAL,
        notify_severity=str(data.get("notify_severity") or scheduler_mod.DEFAULT_SEVERITY).strip().lower(),
        channels=data.get("channels") if data.get("channels") is not None else "",
        enabled=_truthy(data.get("enabled", True)),
    )
    monitor = scheduler_mod.get_monitor(monitor_id)
    _audit(request, "monitor.add", f"id={monitor_id} engagement={engagement} profile={profile}")
    return JSONResponse(status_code=201, content={"ok": True, "id": monitor_id, "monitor": monitor})


@router.patch("/monitors/{monitor_id}")
async def api_monitors_update(request: Request, monitor_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if scheduler_mod.get_monitor(monitor_id) is None:
        raise HTTPException(status_code=404, detail="Monitor tidak ditemukan.")
    data = await _json_body(request)
    kwargs: dict[str, Any] = {}
    if "interval" in data and data["interval"] not in (None, ""):
        kwargs["interval"] = data["interval"]
    if "notify_severity" in data and data["notify_severity"]:
        kwargs["notify_severity"] = str(data["notify_severity"]).strip().lower()
    if "channels" in data and data["channels"] is not None:
        kwargs["channels"] = data["channels"]
    if "profile" in data and data["profile"]:
        prof_name = str(data["profile"]).strip().lower()
        prof = profiles_mod.get_profile(prof_name)
        if prof is None or prof.get("offline"):
            raise ValueError(f"profile monitor tidak valid: {prof_name}")
        kwargs["profile"] = prof_name
    if "target" in data and data["target"]:
        kwargs["target"] = str(data["target"]).strip()
    if kwargs:
        scheduler_mod.update_monitor(monitor_id, **kwargs)
    if "enabled" in data:
        scheduler_mod.set_monitor_enabled(monitor_id, _truthy(data["enabled"]))
    _audit(request, "monitor.update", f"id={monitor_id}")
    return {"ok": True, "monitor": scheduler_mod.get_monitor(monitor_id)}


@router.delete("/monitors/{monitor_id}")
async def api_monitors_delete(request: Request, monitor_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if not scheduler_mod.remove_monitor(monitor_id):
        raise HTTPException(status_code=404, detail="Monitor tidak ditemukan.")
    _audit(request, "monitor.delete", f"id={monitor_id}")
    return {"ok": True, "id": monitor_id}


@router.post("/monitors/{monitor_id}/run")
async def api_monitors_run(request: Request, monitor_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if scheduler_mod.get_monitor(monitor_id) is None:
        raise HTTPException(status_code=404, detail="Monitor tidak ditemukan.")
    data = await _json_body(request)
    try:
        wait_timeout = max(5.0, min(90.0, float(data.get("wait_timeout") or 60.0)))
    except (TypeError, ValueError):
        wait_timeout = 60.0
    notify = _truthy(data.get("notify", True))
    result = await scheduler_mod.run_monitor(monitor_id, notify=notify, wait_timeout=wait_timeout)
    _audit(request, "monitor.run", f"id={monitor_id} scan={result.get('scan_id')}")
    return {"ok": True, "result": result}


# ---------------------------------------------------------------------------
# Notification channels
# ---------------------------------------------------------------------------
def _channel_public(channel_id: int) -> dict[str, Any] | None:
    for item in alerts_mod.list_channels(public=True):
        if int(item.get("id") or 0) == int(channel_id):
            return item
    return None


@router.get("/notifications/channels")
async def api_channels_list(session: dict = Depends(api_guard)) -> dict[str, Any]:
    return {"ok": True, "channels": alerts_mod.list_channels(public=True), "types": alerts_mod.CHANNEL_TYPES}


@router.post("/notifications/channels", status_code=201)
async def api_channels_add(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    ctype = str(data.get("type") or "").strip().lower()
    name = str(data.get("name") or "").strip() or ctype
    cfg = data.get("config")
    if not isinstance(cfg, dict):
        raise ValueError("config kanal harus berupa objek.")
    cid = alerts_mod.save_channel(ctype, name, cfg, enabled=_truthy(data.get("enabled", True)))
    _audit(request, "channel.add", f"id={cid} type={ctype}")
    return JSONResponse(status_code=201, content={"ok": True, "id": cid, "channel": _channel_public(cid)})


@router.put("/notifications/channels/{channel_id}")
async def api_channels_update(request: Request, channel_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    existing = alerts_mod.get_channel(channel_id, decrypt=True)
    if not existing:
        raise HTTPException(status_code=404, detail="Kanal notifikasi tidak ditemukan.")
    data = await _json_body(request)
    ctype = str(data.get("type") or existing["type"]).strip().lower()
    if ctype not in alerts_mod.CHANNEL_TYPES:
        raise ValueError("tipe kanal tidak dikenal.")
    name = str(data.get("name") or existing.get("name") or ctype)
    cfg = data.get("config")
    if cfg is None:
        cfg = {}
    if not isinstance(cfg, dict):
        raise ValueError("config kanal harus berupa objek.")
    enabled = _truthy(data["enabled"]) if "enabled" in data else bool(existing.get("enabled", True))
    alerts_mod.save_channel(ctype, name, cfg, enabled=enabled, channel_id=channel_id)
    _audit(request, "channel.update", f"id={channel_id}")
    return {"ok": True, "id": channel_id, "channel": _channel_public(channel_id)}


@router.delete("/notifications/channels/{channel_id}")
async def api_channels_delete(request: Request, channel_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if not alerts_mod.delete_channel(channel_id):
        raise HTTPException(status_code=404, detail="Kanal notifikasi tidak ditemukan.")
    _audit(request, "channel.delete", f"id={channel_id}")
    return {"ok": True, "id": channel_id}


@router.post("/notifications/channels/{channel_id}/toggle")
async def api_channels_toggle(request: Request, channel_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if alerts_mod.get_channel(channel_id, decrypt=True) is None:
        raise HTTPException(status_code=404, detail="Kanal notifikasi tidak ditemukan.")
    data = await _json_body(request)
    if "enabled" not in data:
        raise ValueError("Field enabled wajib diisi.")
    enabled = _truthy(data.get("enabled"))
    alerts_mod.set_channel_enabled(channel_id, enabled)
    _audit(request, "channel.toggle", f"id={channel_id} enabled={enabled}")
    return {"ok": True, "id": channel_id, "enabled": enabled, "channel": _channel_public(channel_id)}


@router.post("/notifications/channels/{channel_id}/test")
async def api_channels_test(request: Request, channel_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if alerts_mod.get_channel(channel_id, decrypt=True) is None:
        raise HTTPException(status_code=404, detail="Kanal notifikasi tidak ditemukan.")
    try:
        result = await alerts_mod.test_channel(channel_id)
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "error": str(exc)[:300]}
    _audit(request, "channel.test", f"id={channel_id} ok={result.get('ok')}")
    return {"ok": True, "result": result}


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@router.get("/settings")
async def api_settings_get(session: dict = Depends(api_guard)) -> dict[str, Any]:
    payload = _settings_payload()
    return {"ok": True, **payload}


@router.put("/settings/scan")
async def api_settings_scan(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    updates = data.get("values") if isinstance(data.get("values"), dict) else data
    scan = _apply_scan_settings(updates)
    _audit(request, "settings.scan", "update")
    payload = _settings_payload()
    return {"ok": True, "scan": _settings_scan_public(), "settings": payload, "saved": sorted(k for k in updates if k in _SCAN_KEYS)}


@router.put("/settings/oob")
async def api_settings_oob(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    updates = data.get("values") if isinstance(data.get("values"), dict) else data
    _apply_oob_settings(updates)
    _audit(request, "settings.oob", f"provider={settings_mod.get_oob_config().get('provider')}")
    mgr = _oob()
    return {"ok": True, "oob": settings_mod.get_oob_config(), "status": mgr.status()}


@router.put("/settings/integrations")
async def api_settings_integrations(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    values = data.get("values")
    if not isinstance(values, dict):
        values = {k: v for k, v in data.items() if k != "ok"}
    if not values:
        raise ValueError("Tidak ada nilai integrasi yang dikirim.")
    unknown = [k for k in values if k not in settings_mod.DEFAULT_INTEGRATIONS]
    if unknown:
        raise ValueError(f"Kunci integrasi tidak dikenal: {', '.join(sorted(unknown))}")
    clean = {k: str(v if v is not None else "") for k, v in values.items()}
    settings_mod.set_integrations(clean)
    _audit(request, "settings.integrations", f"keys={','.join(sorted(clean))}")
    return {"ok": True, "integrations": settings_mod.public_integrations()}


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------
@router.get("/utils/meta")
async def api_utils_meta(session: dict = Depends(api_guard)) -> dict[str, Any]:
    return {
        "ok": True,
        "encodings": [{"id": k, "label": v} for k, v in encoders_mod.SCHEMES.items()],
        "hashes": [{"id": k, "label": v} for k, v in hash_mod.ALGORITHMS.items()],
        "payload_categories": payloads_mod.list_categories(),
        "http_methods": ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        "dork_types": ["domain", "email", "org", "username"],
    }


@router.post("/utils/encode")
async def api_utils_encode(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    if "data" not in data:
        raise ValueError("Field data wajib diisi.")
    result = encoders_mod.encode(str(data.get("data") or ""), str(data.get("scheme") or "base64"))
    return {"ok": True, "result": result}


@router.post("/utils/decode")
async def api_utils_decode(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    if "data" not in data:
        raise ValueError("Field data wajib diisi.")
    result = encoders_mod.decode(str(data.get("data") or ""), str(data.get("scheme") or "base64"))
    return {"ok": True, "result": result}


@router.post("/utils/encode-all")
async def api_utils_encode_all(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    text = str(data.get("data") or "")
    out: dict[str, Any] = {}
    for scheme in encoders_mod.SCHEMES:
        try:
            out[scheme] = {"ok": True, "value": encoders_mod.encode(text, scheme)}
        except Exception as exc:  # noqa: BLE001
            out[scheme] = {"ok": False, "error": str(exc)}
    return {"ok": True, "results": out}


@router.post("/utils/decode-all")
async def api_utils_decode_all(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    text = str(data.get("data") or "")
    return {"ok": True, "results": encoders_mod.decode_all(text)}


@router.post("/utils/jwt/inspect")
async def api_utils_jwt_inspect(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    token = str(data.get("token") or "").strip()
    if not token:
        raise ValueError("Token JWT wajib diisi.")
    if len(token) > 16384:
        raise ValueError("Token terlalu panjang.")
    return {"ok": True, "result": encoders_mod.jwt_inspect(token)}


@router.post("/utils/hash")
async def api_utils_hash(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    if "text" not in data:
        raise ValueError("Field text wajib diisi.")
    text = str(data.get("text") or "")
    algos = hash_mod.compute_all(text)
    out: dict[str, Any] = {"hashes": algos}
    key = data.get("key")
    if key not in (None, ""):
        algo = str(data.get("algorithm") or "sha256").strip().lower()
        out["hmac"] = hash_mod.compute_hmac(text, str(key), algo)
        out["hmac_algorithm"] = algo
    return {"ok": True, **out}


@router.post("/utils/hash/identify")
async def api_utils_hash_identify(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    value = str(data.get("value") or "").strip()
    if not value:
        raise ValueError("Field value wajib diisi.")
    if len(value) > 4096:
        raise ValueError("Nilai hash terlalu panjang.")
    return {"ok": True, "result": hash_mod.identify_hash(value)}


@router.get("/utils/payloads")
async def api_utils_payloads(
    category: str | None = None, q: str | None = None, session: dict = Depends(api_guard),
) -> dict[str, Any]:
    result = payloads_mod.payload_cheatsheet(category or None, query=q or "")
    return {"ok": True, **result}


@router.post("/utils/repeater")
async def api_utils_repeater(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    method = str(data.get("method") or "GET").strip().upper()
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
        raise ValueError("Method HTTP tidak didukung.")
    url = str(data.get("url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL harus http:// atau https:// yang valid.")
    headers: dict[str, str] = {}
    raw_headers = data.get("headers")
    pairs: list[tuple[Any, Any]] = []
    if isinstance(raw_headers, dict):
        pairs = list(raw_headers.items())
    elif isinstance(raw_headers, list):
        for entry in raw_headers:
            if isinstance(entry, (list, tuple)) and len(entry) == 2:
                pairs.append((entry[0], entry[1]))
            elif isinstance(entry, str) and ":" in entry:
                k, v = entry.split(":", 1)
                pairs.append((k, v))
    elif isinstance(raw_headers, str):
        for line in raw_headers.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                pairs.append((k, v))
    for k, v in pairs:
        key = str(k or "").strip()
        if not key or key.lower() in ("content-length", "transfer-encoding", "connection", "host"):
            continue
        headers[key] = str(v if v is not None else "").strip()[:4096]
    body_obj = data.get("body")
    if body_obj is None:
        body_text = ""
    elif isinstance(body_obj, str):
        body_text = body_obj
    else:
        body_text = json.dumps(body_obj, ensure_ascii=False, indent=2)
    body_bytes = body_text.encode("utf-8")
    if len(body_bytes) > MAX_REPEATER_BODY:
        raise ValueError(f"Body request terlalu besar (maks {MAX_REPEATER_BODY // 1000} KB).")
    try:
        timeout = max(1.0, min(30.0, float(data.get("timeout") or 15.0)))
    except (TypeError, ValueError):
        timeout = 15.0
    follow = _truthy(data.get("follow_redirects", False))
    verify = bool(config.cfg_get("scan.verify_tls", True))
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=follow, verify=verify) as client:
            resp = await client.request(
                method, url, headers=headers, content=(body_bytes if method not in ("GET", "HEAD", "OPTIONS") else None),
            )
    except httpx.HTTPError as exc:
        raise ValueError(f"Request gagal: {type(exc).__name__}: {exc}") from exc
    elapsed_ms = round((time.perf_counter() - started) * 1000.0, 1)
    text = resp.text or ""
    truncated = len(text) > MAX_REPEATER_RESPONSE
    if truncated:
        text = text[:MAX_REPEATER_RESPONSE]
    return {
        "ok": True,
        "status": int(resp.status_code),
        "reason": resp.reason_phrase,
        "url": str(resp.url),
        "http_version": resp.http_version,
        "headers": dict(resp.headers),
        "headers_list": [[k, v] for k, v in resp.headers.multi_items()],
        "body": text,
        "size": len(resp.content),
        "truncated": truncated,
        "elapsed_ms": elapsed_ms,
    }


def _line_list(value: Any, limit: int) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        parts = re.split(r"[\r\n,]+", value)
    elif isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            if item is None:
                continue
            parts.extend(re.split(r"[\r\n]+", str(item)))
    else:
        parts = [str(value)]
    out: list[str] = []
    seen: set[str] = set()
    for p in parts:
        s = p.strip()
        if not s or s in seen:
            continue
        seen.add(s)
        out.append(s)
        if len(out) >= limit:
            break
    return out


@router.post("/utils/login-test")
async def api_utils_login_test(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    url = str(data.get("url") or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL login harus http:// atau https:// yang valid.")
    method = str(data.get("method") or "POST").strip().upper()
    if method not in ("POST", "GET"):
        raise ValueError("Method login tester hanya POST atau GET.")
    max_attempts = _clamp(data.get("max_attempts"), 24, 1, 200)
    usernames = _line_list(data.get("usernames"), max_attempts)
    passwords = _line_list(data.get("passwords"), max_attempts)
    if not usernames:
        wl = str(data.get("username_wordlist") or "usernames.txt").strip()
        usernames = wordlist_mod.load_lines(wl, limit=max_attempts)
    if not passwords:
        wl = str(data.get("password_wordlist") or "passwords.txt").strip()
        passwords = wordlist_mod.load_lines(wl, limit=max_attempts)
    if not usernames or not passwords:
        raise ValueError("Wordlist username/password kosong atau tidak ditemukan.")
    extra_raw = data.get("extra_fields")
    extra: dict[str, str] = {}
    if isinstance(extra_raw, dict):
        for k, v in list(extra_raw.items())[:30]:
            if str(k).strip():
                extra[str(k).strip()] = str(v if v is not None else "")
    login_client = plain_client(delay=0.3, timeout=10.0, retries=1)
    try:
        result = await login_tester_mod.run_login_test(
            login_client,
            url,
            usernames=usernames,
            passwords=passwords,
            username_field=str(data.get("username_field") or "").strip() or None,
            password_field=str(data.get("password_field") or "").strip() or None,
            method=method,
            extra_fields=extra or None,
            success_regex=str(data.get("success_regex") or "").strip() or None,
            failure_regex=str(data.get("failure_regex") or "").strip() or None,
            max_attempts=max_attempts,
            detect_rate_limit=_truthy(data.get("detect_rate_limit", True)),
            stop_on_lockout=_truthy(data.get("stop_on_lockout", True)),
        )
    finally:
        try:
            await login_client.aclose()
        except Exception:  # noqa: BLE001
            pass
    _audit(request, "utils.login_test", f"url={url} attempts={result.get('attempts')}")
    return {"ok": True, "result": result}


@router.post("/utils/dork")
async def api_utils_dork(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    target = str(data.get("target") or "").strip()
    if not target:
        raise ValueError("Target dork wajib diisi.")
    if len(target) > 200:
        raise ValueError("Target terlalu panjang.")
    ttype = str(data.get("target_type") or "domain").strip().lower()
    if ttype not in ("domain", "email", "org", "username"):
        raise ValueError("Tipe target dork tidak dikenal.")
    limit = _clamp(data.get("limit"), 20, 1, 30)
    queries = intel_mod.dork_queries(target, target_type=ttype, limit=limit)
    return {"ok": True, "queries": queries, "target": target, "target_type": ttype}


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------
_REPORT_MEDIA = {"html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8", "json": "application/json; charset=utf-8"}


@router.get("/reports")
async def api_reports_list(limit: int = 50, session: dict = Depends(api_guard)) -> dict[str, Any]:
    items = report_mod.list_reports(limit=_clamp(limit, 50, 1, 200))
    return {"ok": True, "reports": items, "count": len(items)}


@router.post("/reports", status_code=201)
async def api_reports_generate(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    data = await _json_body(request)
    scan_id = _int_value(data.get("scan_id"), "scan_id", low=1)
    fmt = str(data.get("format") or "html").strip().lower()
    if fmt not in ("html", "md", "json"):
        raise ValueError("Format laporan harus html, md, atau json.")
    if not _scan_exists(scan_id):
        raise HTTPException(status_code=404, detail=f"Scan #{scan_id} tidak ditemukan.")
    include_assets = _truthy(data.get("include_assets", True))
    include_diff = _truthy(data.get("include_diff", True))
    try:
        info = await run_in_threadpool(
            report_mod.generate_report, scan_id, fmt,
            include_assets=include_assets, include_diff=include_diff, save=True,
        )
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    info.pop("content", None)
    info.pop("path", None)
    _audit(request, "report.generate", f"scan={scan_id} format={fmt}")
    return JSONResponse(status_code=201, content={"ok": True, "report": info})


@router.get("/reports/file/{filename}")
async def api_reports_file(filename: str, session: dict = Depends(api_guard)) -> FileResponse:
    path = report_mod.resolve_report_file(filename)
    if path is None:
        raise HTTPException(status_code=404, detail="Laporan tidak ditemukan.")
    fmt = path.suffix.lower().lstrip(".")
    download = False
    if fmt == "json" and path.name.startswith("report-scan-"):
        # JSON tetap inline; unduhan ditangani tombol UI dengan query ?download=1
        pass
    return FileResponse(path, media_type=_REPORT_MEDIA.get(fmt, "application/octet-stream"), filename=path.name, content_disposition_type="inline")


# ---------------------------------------------------------------------------
# NIK (offline)
# ---------------------------------------------------------------------------
@router.post("/nik/parse")
async def api_nik_parse(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    if "nik" not in data:
        raise ValueError("Field nik wajib diisi.")
    ref = _parse_ref_date(data.get("reference_date"))
    name = str(data.get("name") or data.get("nama") or "").strip()
    result = nik_mod.parse_nik(data.get("nik"), name=name, reference_date=ref)
    return {"ok": True, "result": result, "disclaimer": nik_mod.DISCLAIMER}


@router.post("/nik/scan")
async def api_nik_scan(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    items = _nik_items_from_payload(data)
    if not items:
        raise ValueError("Tidak ada NIK yang diberikan.")
    ref = _parse_ref_date(data.get("reference_date"))
    batch = await run_in_threadpool(nik_mod.scan_nik_batch, items, reference_date=ref)
    return {"ok": True, "batch": batch}


@router.post("/nik/export")
async def api_nik_export(request: Request, session: dict = Depends(api_guard)) -> Response:
    data = await _json_body(request)
    fmt = str(data.get("format") or "csv").strip().lower()
    if fmt not in ("csv", "json"):
        raise ValueError("Format ekspor harus csv atau json.")
    batch: dict[str, Any] | None = None
    scan_ref = data.get("scan_id")
    if scan_ref not in (None, ""):
        sid = _int_value(scan_ref, "scan_id", low=1)
        row = _scan_exists(sid)
        if not row:
            raise HTTPException(status_code=404, detail=f"Scan #{sid} tidak ditemukan.")
        opts = db.loads(row.get("options_json"), {}) or {}
        saved = opts.get("_nik_result") if isinstance(opts, dict) else None
        if not isinstance(saved, dict) or not saved.get("results"):
            raise ValueError("Hasil NIK untuk scan ini tidak tersedia.")
        batch = saved
        scan_label = f"scan={sid}"
    else:
        items = _nik_items_from_payload(data)
        if not items:
            raise ValueError("Tidak ada NIK yang diberikan untuk diekspor.")
        ref = _parse_ref_date(data.get("reference_date"))
        batch = await run_in_threadpool(nik_mod.scan_nik_batch, items, reference_date=ref)
        scan_label = f"items={len(items)}"
    _audit(request, "nik.export", f"format={fmt} {scan_label}")
    return _nik_export_response(fmt, batch)


@router.get("/nik/regions")
async def api_nik_regions(q: str = "", limit: int = 50, session: dict = Depends(api_guard)) -> dict[str, Any]:
    lim = _clamp(limit, 50, 1, 100)
    regions = nik_mod.search_regions(q, limit=lim) if q.strip() else []
    return {"ok": True, "query": q, "regions": regions, "stats": nik_mod.wilayah_stats()}


# ---------------------------------------------------------------------------
# Code scan (SAST + secrets + SCA)
# ---------------------------------------------------------------------------
def _code_scan_row(row: dict[str, Any], *, with_report: bool = False) -> dict[str, Any]:
    out = {
        "id": row["id"],
        "scan_id": row.get("scan_id"),
        "target": row.get("target"),
        "language": row.get("language"),
        "findings_count": int(row.get("findings_count") or 0),
        "created_at": row.get("created_at"),
    }
    if with_report:
        out["report"] = db.loads(row.get("result_json"), None)
    return out


@router.post("/code/scan")
async def api_code_scan(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    target = str(data.get("target") or data.get("path") or data.get("url") or data.get("github_url") or "").strip()
    if not target:
        raise ValueError("Target path atau URL repository wajib diisi.")
    if len(target) > 2000:
        raise ValueError("Target terlalu panjang.")
    languages_raw = data.get("languages")
    if isinstance(languages_raw, str):
        languages: list[str] | None = [x.strip() for x in languages_raw.split(",") if x.strip()] or None
    elif isinstance(languages_raw, list):
        languages = [str(x).strip() for x in languages_raw if str(x).strip()] or None
    else:
        languages = None
    max_files = _clamp(data.get("max_files"), 2000, 1, 5000)
    include_secrets = _truthy(data.get("include_secrets", True))
    include_history = _truthy(data.get("include_history", False))
    include_sca = _truthy(data.get("include_sca", True))
    osv_query = _truthy(data.get("osv_query", True))
    report = await scan_repo_mod.scan_repo(
        target,
        languages=languages,
        include_secrets=include_secrets,
        include_history=include_history,
        include_sca=include_sca,
        max_files=max_files,
        osv_query=osv_query,
    )
    payload = scan_repo_mod.report_to_dict(report)
    lang_label = ",".join(languages) if languages else "auto"
    record_id = scan_repo_mod.persist_code_scan(None, str(payload.get("target") or target), lang_label, len(payload.get("findings") or []), payload)
    _audit(request, "code.scan", f"id={record_id} target={target} findings={len(payload.get('findings') or [])}")
    return {"ok": True, "id": record_id, "record_id": record_id, "report": payload}


@router.get("/code/scans")
async def api_code_scans(limit: int = 30, session: dict = Depends(api_guard)) -> dict[str, Any]:
    lim = _clamp(limit, 30, 1, 200)
    rows = db.query("SELECT * FROM code_scans ORDER BY id DESC LIMIT ?", (lim,))
    return {"ok": True, "scans": [_code_scan_row(r) for r in rows]}


@router.get("/code/scans/{record_id}")
async def api_code_scan_detail(record_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    row = db.query_one("SELECT * FROM code_scans WHERE id = ?", (record_id,))
    if not row:
        raise HTTPException(status_code=404, detail="Hasil code scan tidak ditemukan.")
    return {"ok": True, "scan": _code_scan_row(row), "report": db.loads(row.get("result_json"), None)}


# ---------------------------------------------------------------------------
# Terminal mode
# ---------------------------------------------------------------------------
@router.post("/terminal/mode")
async def api_terminal_mode(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    mode = str(data.get("mode") or "").strip().lower()
    sid = int(session["id"])
    uid = int(session["user_id"])
    if mode not in ("safe", "full"):
        raise ValueError("Mode terminal harus 'safe' atau 'full'.")
    if mode == "full":
        if not routes_ws.POSIX_SHELL_AVAILABLE:
            raise ValueError("Full Shell hanya tersedia di POSIX (Linux/Termux). Gunakan Safe Console.")
        password = str(data.get("password") or "")
        user = auth.get_user_row(uid)
        if not user or not auth.verify_password_hash(user.get("password_hash", ""), password):
            raise ValueError("Password salah. Full Shell memerlukan verifikasi password.")
        auth.set_full_shell(sid, True)
    else:
        auth.set_full_shell(sid, False)
    closed = await routes_ws.close_terminals_for_session(sid, code=4002)
    _audit(request, "terminal.mode", f"mode={mode} closed={closed}")
    return {"ok": True, "mode": mode, "full_shell": mode == "full", "closed_terminals": closed}


# ---------------------------------------------------------------------------
# Auth: logout, sessions, password, username, 2FA
# ---------------------------------------------------------------------------
@router.post("/auth/logout")
async def api_logout(request: Request, session: dict = Depends(api_guard)) -> JSONResponse:
    token = request.cookies.get(SESSION_COOKIE) or ""
    sid = int(session["id"])
    try:
        auth.revoke_session(sid, int(session["user_id"]))
    except Exception:  # noqa: BLE001
        if token:
            auth.revoke_by_token(token)
    closed = await routes_ws.close_terminals_for_session(sid, code=4001)
    _audit(request, "auth.logout", f"session={sid} closed_terminals={closed}")
    response = JSONResponse({"ok": True, "closed_terminals": closed})
    clear_session_cookie(response, request)
    return response


@router.get("/auth/sessions")
async def api_auth_sessions(session: dict = Depends(api_guard)) -> dict[str, Any]:
    current_id = int(session["id"])
    items = auth.list_sessions(int(session["user_id"]))
    for item in items:
        item["id"] = int(item["id"])
        item["current"] = item["id"] == current_id
        item["active"] = bool(item.get("active"))
    return {"ok": True, "sessions": items, "current_session_id": current_id}


@router.post("/auth/sessions/revoke-others")
async def api_auth_sessions_revoke_others(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    uid = int(session["user_id"])
    sid = int(session["id"])
    revoked = auth.revoke_other_sessions(uid, keep_session_id=sid)
    closed = await routes_ws.close_terminals_except(sid, code=4001)
    _audit(request, "auth.sessions.revoke_others", f"revoked={revoked} closed={closed}")
    return {"ok": True, "revoked": int(revoked), "closed_terminals": closed}


@router.post("/auth/sessions/{session_id}/revoke")
async def api_auth_session_revoke(request: Request, session_id: int, session: dict = Depends(api_guard)) -> dict[str, Any]:
    if int(session_id) == int(session["id"]):
        raise ValueError("Gunakan Logout untuk mengakhiri sesi yang sedang dipakai.")
    if not auth.revoke_session(session_id, int(session["user_id"])):
        raise HTTPException(status_code=404, detail="Sesi tidak ditemukan.")
    closed = await routes_ws.close_terminals_for_session(session_id, code=4001)
    _audit(request, "auth.session.revoke", f"session={session_id} closed={closed}")
    return {"ok": True, "id": session_id, "closed_terminals": closed}


@router.post("/auth/change-password")
async def api_auth_change_password(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    uid = int(session["user_id"])
    current_sid = int(session["id"])
    old_sessions = auth.list_sessions(uid)
    auth.change_password(uid, str(data.get("current_password") or ""), str(data.get("new_password") or ""), keep_session_id=current_sid)
    closed = 0
    for item in old_sessions:
        s_id = int(item["id"])
        if s_id != current_sid and item.get("active"):
            closed += await routes_ws.close_terminals_for_session(s_id, code=4001)
    _audit(request, "auth.password.change", f"closed={closed}")
    return {"ok": True, "closed_terminals": closed, "sessions_revoked": True}


@router.post("/auth/username")
async def api_auth_username(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    new_name = auth.set_username(int(session["user_id"]), str(data.get("username") or ""), str(data.get("password") or ""))
    _audit(request, "auth.username.change", f"username={new_name}")
    return {"ok": True, "username": new_name}


@router.post("/auth/2fa/setup")
async def api_auth_2fa_setup(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    info = auth.totp_setup(int(session["user_id"]))
    _audit(request, "auth.2fa.setup", "secret dibuat (belum aktif)")
    return {"ok": True, "secret": info["secret"], "otpauth_uri": info["otpauth_uri"]}


@router.post("/auth/2fa/confirm")
async def api_auth_2fa_confirm(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    codes = auth.totp_confirm(int(session["user_id"]), str(data.get("code") or ""))
    _audit(request, "auth.2fa.enable", "2FA aktif")
    return {"ok": True, "recovery_codes": codes, "totp_enabled": True}


@router.post("/auth/2fa/disable")
async def api_auth_2fa_disable(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    auth.totp_disable(int(session["user_id"]), str(data.get("password") or ""))
    _audit(request, "auth.2fa.disable", "2FA nonaktif")
    return {"ok": True, "totp_enabled": False}


@router.post("/auth/2fa/recovery-codes")
async def api_auth_2fa_recovery(request: Request, session: dict = Depends(api_guard)) -> dict[str, Any]:
    data = await _json_body(request)
    codes = auth.regenerate_recovery_codes(int(session["user_id"]), str(data.get("password") or ""))
    _audit(request, "auth.2fa.recovery", "recovery codes dibuat ulang")
    return {"ok": True, "recovery_codes": codes}


__all__ = ["router"]
