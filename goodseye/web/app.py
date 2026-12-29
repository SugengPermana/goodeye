"""Aplikasi FastAPI Goods Eye: panel web/PWA, API, dan WebSocket terminal."""
from __future__ import annotations

import contextlib
import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import __version__, auth, config, db
from ..core import engine as engine_mod
from ..core import oob as oob_mod
from ..core.jobs import manager
from ..core.logger import get_logger
from ..core.ratelimit import LoginGuard
from ..modules.monitor import scheduler as scheduler_mod
from . import routes_api, routes_auth, routes_ws
from .routes_auth import SESSION_COOKIE, client_ip, is_https, get_request_session

log = get_logger("web.app")

STATIC_DIR = Path(__file__).resolve().parent / "static"
BRAND = "Goods Eye"
CREDIT = "Developed by Geng"

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self' ws: wss:; "
    "manifest-src 'self'; "
    "worker-src 'self'; "
    "frame-ancestors 'none'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}


def _build_login_guard() -> LoginGuard:
    def _num(path: str, default: float) -> float:
        try:
            return float(config.cfg_get(path, default) or default)
        except (TypeError, ValueError):
            return default

    return LoginGuard(
        max_attempts=max(1, int(_num("auth.login_max_attempts", 5))),
        window_seconds=max(30.0, _num("auth.login_window_minutes", 15) * 60.0),
        lockout_seconds=max(30.0, _num("auth.login_lockout_minutes", 15) * 60.0),
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    try:
        manager.mark_interrupted()
    except Exception as exc:  # noqa: BLE001
        log.warning("gagal menandai scan terputus: %s", exc)
    engine_mod.configure_engine()
    try:
        from ..plugins.loader import get_store

        get_store().load_all()
    except Exception as exc:  # noqa: BLE001
        log.warning("gagal memuat template saat startup: %s", exc)
    try:
        scheduler_mod.start_scheduler()
    except Exception as exc:  # noqa: BLE001
        log.warning("gagal memulai scheduler monitor: %s", exc)
    try:
        yield
    finally:
        with contextlib.suppress(Exception):
            await scheduler_mod.stop_scheduler()
        with contextlib.suppress(Exception):
            await routes_ws.close_all_terminals()


def _static_file(name: str, media_type: str | None = None, headers: dict[str, str] | None = None) -> Response:
    path = STATIC_DIR / name
    if not path.is_file():
        return JSONResponse({"ok": False, "error": f"Berkas statis '{name}' belum tersedia."}, status_code=404)
    return FileResponse(path, media_type=media_type, headers=headers)


def create_app() -> FastAPI:
    app = FastAPI(
        title="Goods Eye",
        version=__version__,
        description="Goods Eye — security testing toolkit. Developed by Geng.",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.login_guard = _build_login_guard()

    # ------------------------------------------------------------------
    # Middleware: security headers + cache policy
    # ------------------------------------------------------------------
    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        response = await call_next(request)
        for key, value in SECURITY_HEADERS.items():
            response.headers.setdefault(key, value)
        path = request.url.path
        if is_https(request):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        cache = response.headers.get("Cache-Control")
        if path.startswith("/static/"):
            if not cache:
                response.headers["Cache-Control"] = "public, max-age=3600"
        elif path in ("/manifest.webmanifest", "/sw.js"):
            response.headers.setdefault("Cache-Control", "no-cache")
        elif not cache:
            response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------
    # Exception handlers (JSON konsisten untuk /api)
    # ------------------------------------------------------------------
    @app.exception_handler(StarletteHTTPException)
    async def _http_exception(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api/"):
            detail = exc.detail if isinstance(exc.detail, str) else json.dumps(exc.detail, ensure_ascii=False, default=str)
            return JSONResponse(
                {"ok": False, "error": detail, "detail": exc.detail},
                status_code=exc.status_code,
                headers=getattr(exc, "headers", None),
            )
        return await http_exception_handler(request, exc)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        if request.url.path.startswith("/api/"):
            return JSONResponse(
                {"ok": False, "error": "Parameter permintaan tidak valid.", "detail": exc.errors()},
                status_code=422,
            )
        return JSONResponse({"ok": False, "error": "Parameter tidak valid."}, status_code=422)

    @app.exception_handler(ValueError)
    async def _value_error(request: Request, exc: ValueError):
        msg = str(exc) or "Permintaan tidak valid."
        return JSONResponse({"ok": False, "error": msg, "detail": msg}, status_code=400)

    @app.exception_handler(oob_mod.OOBError)
    async def _oob_error(request: Request, exc: oob_mod.OOBError):
        msg = str(exc) or "Kesalahan OOB."
        return JSONResponse({"ok": False, "error": msg, "detail": msg}, status_code=400)

    @app.exception_handler(PermissionError)
    async def _permission_error(request: Request, exc: PermissionError):
        msg = str(exc) or "Akses ditolak."
        return JSONResponse({"ok": False, "error": msg, "detail": msg}, status_code=403)

    # ------------------------------------------------------------------
    # Halaman & berkas PWA
    # ------------------------------------------------------------------
    @app.get("/", include_in_schema=False)
    async def index_page(request: Request):
        session = get_request_session(request)
        if not session:
            return RedirectResponse("/login", status_code=303)
        path = STATIC_DIR / "index.html"
        if not path.is_file():
            return HTMLResponse("<h1>Goods Eye</h1><p>Frontend belum tersedia.</p>", status_code=503)
        return FileResponse(path, media_type="text/html; charset=utf-8", headers={"Cache-Control": "no-store"})

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        try:
            db.query_one("SELECT 1 AS ok")
            initialized = auth.count_users() > 0
            return JSONResponse(
                {
                    "status": "ok",
                    "app": BRAND,
                    "version": __version__,
                    "credit": CREDIT,
                    "initialized": initialized,
                    "time": db.now_iso(),
                }
            )
        except Exception as exc:  # noqa: BLE001
            return JSONResponse(
                {"status": "error", "app": BRAND, "version": __version__, "error": str(exc)[:200]},
                status_code=503,
            )

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def manifest():
        return _static_file("manifest.webmanifest", media_type="application/manifest+json")

    @app.get("/sw.js", include_in_schema=False)
    async def service_worker():
        return _static_file("sw.js", media_type="application/javascript", headers={"Service-Worker-Allowed": "/"})

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon():
        for name in ("favicon.ico", "icon-192.png"):
            path = STATIC_DIR / name
            if path.is_file():
                return FileResponse(path, media_type="image/x-icon" if name.endswith(".ico") else "image/png")
        return Response(status_code=204)

    @app.get("/apple-touch-icon.png", include_in_schema=False)
    async def apple_touch_icon():
        return _static_file("apple-touch-icon.png", media_type="image/png")

    @app.get("/offline.html", include_in_schema=False)
    async def offline_page():
        return _static_file("offline.html", media_type="text/html; charset=utf-8")

    @app.get("/robots.txt", include_in_schema=False)
    async def robots():
        return Response("User-agent: *\nDisallow: /\n", media_type="text/plain; charset=utf-8")

    # ------------------------------------------------------------------
    # OOB webhook callback (tanpa auth; dipanggil target/Interactsh)
    # ------------------------------------------------------------------
    @app.api_route(
        "/oob/c/{token_corr}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        include_in_schema=False,
    )
    async def oob_webhook(token_corr: str, request: Request):
        if len(token_corr) > 200:
            return JSONResponse({"ok": False}, status_code=404)
        raw_body = await request.body()
        if len(raw_body) > 64 * 1024:
            raw_body = raw_body[: 64 * 1024]
        body_text = raw_body.decode("utf-8", errors="replace")
        payload: dict[str, Any] = {
            "query": dict(request.query_params),
            "headers": {
                "user-agent": request.headers.get("user-agent", "")[:300],
                "content-type": request.headers.get("content-type", "")[:120],
            },
            "body": body_text[:16000],
            "protocol": request.method,
        }
        if body_text and "json" in (request.headers.get("content-type") or "").lower():
            with contextlib.suppress(ValueError):
                parsed = json.loads(body_text)
                if isinstance(parsed, dict):
                    payload["json"] = parsed
        elif body_text and "application/x-www-form-urlencoded" in (request.headers.get("content-type") or "").lower():
            with contextlib.suppress(Exception):
                form = await request.form()
                payload["form"] = {str(k): str(v)[:2000] for k, v in form.items()}
        try:
            recorded = oob_mod.OOBManager().record_webhook_interaction(
                token_corr, request.method.lower(), client_ip(request), payload
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("gagal mencatat interaksi OOB: %s", exc)
            recorded = False
        return Response("ok\n" if recorded else "not found\n", status_code=200 if recorded else 404, media_type="text/plain")

    # ------------------------------------------------------------------
    # Router & static
    # ------------------------------------------------------------------
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    app.include_router(routes_auth.router)
    app.include_router(routes_api.router)
    app.include_router(routes_ws.router)

    return app


app = create_app()

__all__ = ["app", "create_app", "STATIC_DIR"]
