"""Halaman login Goods Eye: password + langkah TOTP 2FA, cookie session, CSRF form.

Halaman login sengaja berupa HTML statis (tanpa framework template) agar
dependency tetap ringan dan aman di Termux. Semua placeholder diisi dengan
HTML-escaped values.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import secrets
import time
from pathlib import Path
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from .. import auth, config, crypto, db
from ..core.logger import audit

SESSION_COOKIE = "ge_session"
PENDING_KEY_LABEL = "login-pending-v1"
PENDING_TTL_SECONDS = 300
_LOGIN_TEMPLATE = Path(__file__).resolve().parent / "static" / "login.html"

router = APIRouter()


# ---------------------------------------------------------------------------
# Helper request / cookie
# ---------------------------------------------------------------------------
def _truthy_env(name: str) -> bool:
    return str(__import__("os").environ.get(name, "")).strip().lower() in ("1", "true", "yes", "on")


def _trust_proxy() -> bool:
    return _truthy_env("GOODSEYE_TRUST_PROXY")


def client_ip(request: Request) -> str:
    """IP klien tepercaya. X-Forwarded-For hanya dipakai bila GOODSEYE_TRUST_PROXY=1."""
    if _trust_proxy():
        xff = request.headers.get("x-forwarded-for", "")
        first = xff.split(",")[0].strip()
        if first:
            return first[:100]
    return (request.client.host if request.client else "")[:100]


def is_https(request: Request) -> bool:
    if request.url.scheme == "https":
        return True
    if _trust_proxy():
        proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        return proto == "https"
    return False


def set_session_cookie(response: Response, token: str, request: Request) -> None:
    try:
        ttl_hours = float(config.cfg_get("auth.session_ttl_hours", 12) or 12)
    except (TypeError, ValueError):
        ttl_hours = 12.0
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=max(60, int(ttl_hours * 3600)),
        httponly=True,
        samesite="strict",
        secure=is_https(request),
        path="/",
    )


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        samesite="strict",
        secure=is_https(request),
    )


def get_request_session(request: Request) -> dict | None:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        return auth.lookup_session(token)
    except Exception:  # noqa: BLE001 — DB belum siap / token rusak
        return None


# ---------------------------------------------------------------------------
# Pending token 2FA (HMAC stateless, berlaku ±5 menit)
# ---------------------------------------------------------------------------
def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def issue_pending(user_id: int, ttl: int = PENDING_TTL_SECONDS) -> str:
    exp = int(time.time()) + max(30, int(ttl))
    nonce = secrets.token_urlsafe(10)
    msg = f"{int(user_id)}.{exp}.{nonce}"
    sig = hmac.new(crypto.derive_key(PENDING_KEY_LABEL), msg.encode("utf-8"), hashlib.sha256).digest()
    return f"{msg}.{_b64u(sig)}"


def verify_pending(token: str | None) -> int | None:
    if not token or not isinstance(token, str):
        return None
    parts = token.split(".")
    if len(parts) != 4:
        return None
    uid_s, exp_s, nonce, sig_s = parts
    try:
        uid = int(uid_s)
        exp = int(exp_s)
    except ValueError:
        return None
    if uid <= 0 or exp < int(time.time()) or exp > int(time.time()) + PENDING_TTL_SECONDS + 60:
        return None
    expected = hmac.new(
        crypto.derive_key(PENDING_KEY_LABEL), f"{uid_s}.{exp_s}.{nonce}".encode("utf-8"), hashlib.sha256
    ).digest()
    try:
        given = _b64u_decode(sig_s)
    except Exception:  # noqa: BLE001
        return None
    if not hmac.compare_digest(expected, given):
        return None
    return uid


# ---------------------------------------------------------------------------
# Render
# ---------------------------------------------------------------------------
def safe_next(value: str | None) -> str:
    """Hanya izinkan path lokal relatif (cegah open redirect)."""
    raw = (value or "").strip()
    if not raw or len(raw) > 300:
        return "/"
    if not raw.startswith("/") or raw.startswith("//") or "\\" in raw or "://" in raw:
        return "/"
    if any(ord(c) < 0x20 for c in raw):
        return "/"
    return raw


def _login_template() -> str:
    try:
        return _LOGIN_TEMPLATE.read_text(encoding="utf-8")
    except OSError:
        return "<!doctype html><html><body><h1>Goods Eye</h1><p>Template login tidak ditemukan.</p></body></html>"


def render_login(
    *,
    step: str = "password",
    username: str = "",
    next_url: str = "/",
    csrf_token: str | None = None,
    pending: str = "",
    error: str = "",
    notice: str = "",
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> HTMLResponse:
    step = "totp" if step == "totp" else "password"
    if csrf_token is None:
        csrf_token = auth.issue_form_csrf("2fa" if step == "totp" else "login")
    error_block = (
        f'<div class="auth-msg auth-msg--error" role="alert">{html.escape(error)}</div>' if error else ""
    )
    notice_block = (
        f'<div class="auth-msg auth-msg--notice" role="status">{html.escape(notice)}</div>' if notice else ""
    )
    hidden_pending = (
        f'<input type="hidden" name="pending" value="{html.escape(pending, quote=True)}">' if pending else ""
    )
    tpl = _login_template()
    replacements = {
        "{{step}}": step,
        "{{form_action}}": "/login/2fa" if step == "totp" else "/login",
        "{{csrf_token}}": html.escape(csrf_token, quote=True),
        "{{hidden_pending}}": hidden_pending,
        "{{username}}": html.escape(username, quote=True),
        "{{next}}": html.escape(next_url, quote=True),
        "{{error_block}}": error_block,
        "{{notice_block}}": notice_block,
        "{{year}}": str(db.utcnow().year),
    }
    for key, value in replacements.items():
        tpl = tpl.replace(key, value)
    return HTMLResponse(tpl, status_code=status_code, headers=headers or {})


async def _read_form(request: Request) -> dict[str, str]:
    try:
        form = await request.form()
    except Exception:  # noqa: BLE001
        return {}
    out: dict[str, str] = {}
    for key, value in form.items():
        out[str(key)] = value if isinstance(value, str) else ""
    return out


def _minutes(seconds: int) -> int:
    return max(1, int((int(seconds) + 59) // 60))


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, next: str = "/"):
    next_url = safe_next(next or request.query_params.get("next"))
    if get_request_session(request):
        return RedirectResponse(next_url, status_code=303)
    notice = ""
    try:
        if auth.count_users() == 0:
            notice = "Belum ada pengguna. Jalankan `goodseye init` di terminal backend terlebih dahulu."
    except Exception:  # noqa: BLE001
        notice = "Database belum siap. Jalankan `goodseye init` terlebih dahulu."
    return render_login(step="password", next_url=next_url, notice=notice)


@router.post("/login")
async def login_submit(request: Request):
    form = await _read_form(request)
    username = str(form.get("username") or "").strip()
    password = str(form.get("password") or "")
    next_url = safe_next(form.get("next"))
    csrf = str(form.get("csrf_token") or "")

    if not auth.verify_form_csrf(csrf, "login", max_age=3600):
        return render_login(
            step="password",
            username=username,
            next_url=next_url,
            error="Sesi formulir kedaluwarsa. Muat ulang halaman lalu coba lagi.",
            status_code=400,
        )

    ip = client_ip(request)
    guard = request.app.state.login_guard
    allowed, retry_after = guard.check(ip, username)
    if not allowed:
        audit(None, "login.locked", f"username={username}", ip)
        return render_login(
            step="password",
            username=username,
            next_url=next_url,
            error=f"Terlalu banyak percobaan gagal. Coba lagi dalam {_minutes(retry_after)} menit.",
            status_code=429,
            headers={"Retry-After": str(max(1, int(retry_after)))},
        )

    try:
        row = auth.authenticate(username, password)
    except Exception:  # noqa: BLE001
        row = None

    if not row:
        locked, seconds = guard.record_failure(ip, username)
        audit(None, "login.failed", f"username={username}", ip)
        if locked:
            msg = f"Terlalu banyak percobaan gagal. Login dikunci sementara selama {_minutes(seconds)} menit."
        else:
            remaining = guard.remaining(ip, username)
            msg = "Username atau password salah." + (
                f" Sisa percobaan sebelum dikunci: {remaining}." if remaining > 0 else ""
            )
        return render_login(
            step="password",
            username=username,
            next_url=next_url,
            error=msg,
            status_code=429 if locked else 401,
            headers={"Retry-After": str(max(1, int(seconds)))} if locked else None,
        )

    if row.get("totp_enabled"):
        pending = issue_pending(int(row["id"]))
        return render_login(
            step="totp",
            username=row["username"],
            next_url=next_url,
            csrf_token=auth.issue_form_csrf("2fa"),
            pending=pending,
        )

    return _complete_login(request, row, next_url)


@router.post("/login/2fa")
async def login_2fa(request: Request):
    form = await _read_form(request)
    code = str(form.get("code") or "").strip()
    pending = str(form.get("pending") or "")
    next_url = safe_next(form.get("next"))
    csrf = str(form.get("csrf_token") or "")

    if not auth.verify_form_csrf(csrf, "2fa", max_age=3600):
        return render_login(
            step="password",
            next_url=next_url,
            error="Sesi formulir kedaluwarsa. Silakan login ulang.",
            status_code=400,
        )
    uid = verify_pending(pending)
    if uid is None:
        return render_login(
            step="password",
            next_url=next_url,
            error="Verifikasi 2FA kedaluwarsa. Silakan login ulang.",
            status_code=400,
        )
    row = auth.get_user_row(uid)
    if not row or not row.get("totp_enabled"):
        return render_login(
            step="password",
            next_url=next_url,
            error="2FA tidak aktif untuk akun ini. Silakan login ulang.",
            status_code=400,
        )

    ip = client_ip(request)
    username = row["username"]
    guard = request.app.state.login_guard
    allowed, retry_after = guard.check(ip, username)
    if not allowed:
        audit(int(uid), "login.locked", f"username={username}", ip)
        return render_login(
            step="totp",
            username=username,
            next_url=next_url,
            csrf_token=auth.issue_form_csrf("2fa"),
            pending=issue_pending(int(uid)),
            error=f"Terlalu banyak percobaan gagal. Coba lagi dalam {_minutes(retry_after)} menit.",
            status_code=429,
            headers={"Retry-After": str(max(1, int(retry_after)))},
        )

    ok = False
    if code:
        compact = code.replace(" ", "")
        if compact.isdigit() and len(compact) == 6:
            try:
                ok = auth.totp_verify_user(int(uid), compact)
            except Exception:  # noqa: BLE001
                ok = False
        if not ok:
            try:
                ok = auth.verify_recovery_code(int(uid), code)
            except Exception:  # noqa: BLE001
                ok = False

    if not ok:
        locked, seconds = guard.record_failure(ip, username)
        audit(int(uid), "login.2fa_failed", f"username={username}", ip)
        if locked:
            msg = f"Terlalu banyak percobaan gagal. Login dikunci sementara selama {_minutes(seconds)} menit."
        else:
            msg = "Kode autentikator atau recovery code tidak valid."
        return render_login(
            step="totp",
            username=username,
            next_url=next_url,
            csrf_token=auth.issue_form_csrf("2fa"),
            pending=issue_pending(int(uid)),
            error=msg,
            status_code=429 if locked else 401,
            headers={"Retry-After": str(max(1, int(seconds)))} if locked else None,
        )

    guard.record_success(ip, username)
    audit(int(uid), "login.2fa", f"username={username}", ip)
    return _complete_login(request, row, next_url)


def _complete_login(request: Request, row: dict, next_url: str) -> RedirectResponse:
    ip = client_ip(request)
    user_agent = request.headers.get("user-agent", "")
    token, sess = auth.create_session(int(row["id"]), ip=ip, user_agent=user_agent)
    auth.set_last_login(int(row["id"]))
    try:
        request.app.state.login_guard.record_success(ip, row["username"])
    except Exception:  # noqa: BLE001
        pass
    audit(int(row["id"]), "login.success", f"username={row['username']} session={sess['id']}", ip)
    response = RedirectResponse(next_url or "/", status_code=303)
    set_session_cookie(response, token, request)
    return response


__all__ = [
    "SESSION_COOKIE",
    "router",
    "client_ip",
    "is_https",
    "set_session_cookie",
    "clear_session_cookie",
    "get_request_session",
    "issue_pending",
    "verify_pending",
    "safe_next",
    "render_login",
    "quote",
]
