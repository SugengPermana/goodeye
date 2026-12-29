"""HTTP client async berbasis httpx: rate limiter, retry/backoff, scope, auth profile."""
from __future__ import annotations

import asyncio
import random
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from .. import config
from . import authprofiles
from .ratelimit import RateLimiter
from .scope import ScopeGuard, ScopeError

DEFAULT_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "en-US,en;q=0.9,id;q=0.8",
}


class RequestBudgetExceeded(RuntimeError):
    pass


AuthProfileError = authprofiles.AuthProfileError


def _dig(data: Any, dotted: str) -> Any:
    node = data
    for part in dotted.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


class HttpClient:
    def __init__(
        self,
        *,
        concurrency: int = 5,
        delay: float = 0.5,
        jitter: float = 0.3,
        timeout: float = 15.0,
        retries: int = 2,
        user_agent: str | None = None,
        proxy: str | None = None,
        verify: bool = True,
        follow_redirects: bool = False,
        headers: dict[str, str] | None = None,
        scope: ScopeGuard | None = None,
        auth_profile: dict | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_requests: int | None = None,
    ):
        self.concurrency = max(1, int(concurrency))
        self.delay = max(0.0, float(delay))
        self.retries = max(0, int(retries))
        self.timeout = float(timeout)
        self.verify = verify
        self.follow_redirects = follow_redirects
        rate = (1.0 / self.delay) if self.delay > 0 else 1000.0
        self._limiter = RateLimiter(rate=rate, burst=1, jitter=jitter)
        self._sem = asyncio.Semaphore(self.concurrency)
        self.user_agent = user_agent or config.cfg_get("scan.user_agent") or "Mozilla/5.0"
        self.extra_headers = dict(headers or {})
        self.scope = scope
        self.profile = auth_profile
        self.transport = transport
        self.max_requests = int(max_requests) if max_requests else None
        self.requests_made = 0
        self._client: httpx.AsyncClient | None = None
        self._auth_ready = False
        self._dynamic_headers: dict[str, str] = {}
        self._login_lock = asyncio.Lock()
        self._oauth_token: str | None = None
        self._oauth_expiry: float = 0.0
        self._proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            kwargs: dict[str, Any] = {
                "timeout": httpx.Timeout(self.timeout),
                "follow_redirects": self.follow_redirects,
                "verify": self.verify,
                "headers": {"User-Agent": self.user_agent, **DEFAULT_HEADERS},
            }
            if self._proxy:
                kwargs["proxy"] = self._proxy
            if self.transport is not None:
                kwargs["transport"] = self.transport
            kwargs["event_hooks"] = {"response": [self._scope_redirect_guard]}
            self._client = httpx.AsyncClient(**kwargs)
        return self._client

    async def _scope_redirect_guard(self, response: httpx.Response) -> None:
        """Blokir redirect yang mengarah ke luar scope sebelum diikuti."""
        if self.scope is None:
            return
        if response.status_code not in (301, 302, 303, 307, 308):
            return
        location = response.headers.get("location")
        if not location:
            return
        nxt = urljoin(str(response.url), location)
        if not self.scope.allows_url(nxt):
            ok, reason = self.scope.check(nxt)
            raise ScopeError(f"redirect ke luar scope diblokir: {reason or nxt}")

    async def __aenter__(self) -> "HttpClient":
        await self._ensure_client()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            finally:
                self._client = None

    # ------------------------------------------------------------------
    # Auth profile
    # ------------------------------------------------------------------
    async def _prepare_auth(self) -> None:
        if self._auth_ready or not self.profile:
            self._auth_ready = True
            return
        async with self._login_lock:
            if self._auth_ready:
                return
            client = await self._ensure_client()
            prof = self.profile
            for k, v in (prof.get("headers") or {}).items():
                client.headers[k] = str(v)
            for k, v in (prof.get("cookies") or {}).items():
                client.cookies.set(k, str(v))
            if prof.get("type") == "basic":
                client.headers["Authorization"] = authprofiles.basic_header(prof)
            elif prof.get("type") == "form":
                await self._form_login()
            elif prof.get("type") == "oauth2_client":
                await self._oauth_login()
            self._auth_ready = True

    def _apply_query_auth(self, url: str, params: Any) -> tuple[str, Any]:
        qp = (self.profile or {}).get("flow", {}).get("query_param") if self.profile else None
        if not qp or not self.profile:
            return url, params
        api_key = (self.profile.get("headers") or {}).get(
            next(iter(self.profile.get("headers") or {}), ""), ""
        )
        if not api_key:
            return url, params
        if isinstance(params, dict):
            merged = dict(params)
            merged.setdefault(qp, api_key)
            return url, merged
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}{qp}={api_key}", params

    async def _form_login(self) -> None:
        prof = self.profile or {}
        flow = prof.get("flow") or {}
        token = prof.get("token") or {}
        client = await self._ensure_client()
        data = dict(flow.get("extra_fields") or {})
        data[flow.get("username_field") or "username"] = token.get("username", "")
        data[flow.get("password_field") or "password"] = token.get("password", "")
        method = (flow.get("method") or "POST").upper()
        ctype = flow.get("content_type") or "form"
        kwargs: dict[str, Any] = {"follow_redirects": True}
        if method == "GET":
            kwargs["params"] = data
        elif ctype == "json":
            kwargs["json"] = data
        else:
            kwargs["data"] = data
        try:
            resp = await client.request(method, flow["login_url"], **kwargs)
        except httpx.HTTPError as exc:
            raise AuthProfileError(f"form login gagal: {exc}") from exc
        text = resp.text or ""
        fail_text = flow.get("fail_text") or ""
        if resp.status_code >= 400 or (fail_text and fail_text.lower() in text.lower()):
            raise AuthProfileError(f"form login ditolak (HTTP {resp.status_code})")
        token_field = flow.get("token_field") or ""
        if token_field:
            value = None
            try:
                value = _dig(resp.json(), token_field)
            except Exception:
                value = None
            if value is None:
                # fallback: regex token di body
                import re

                m = re.search(rf'["\']?{re.escape(token_field.split(".")[-1])}["\']?\s*[:=]\s*["\']([^"\']+)["\']', text)
                value = m.group(1) if m else None
            if not value:
                raise AuthProfileError(f"token field '{token_field}' tidak ditemukan pada respons login")
            header = flow.get("token_header") or "Authorization"
            prefix = flow.get("token_prefix")
            prefix = "Bearer " if prefix is None else prefix
            self._dynamic_headers[header] = f"{prefix}{value}" if prefix else str(value)

    async def _oauth_login(self) -> None:
        prof = self.profile or {}
        flow = prof.get("flow") or {}
        token = prof.get("token") or {}
        client = await self._ensure_client()
        data = {
            "grant_type": "client_credentials",
            "client_id": token.get("client_id", ""),
            "client_secret": token.get("client_secret", ""),
        }
        if flow.get("scope"):
            data["scope"] = flow["scope"]
        auth = None
        if flow.get("client_auth") == "basic":
            data.pop("client_id", None)
            data.pop("client_secret", None)
            auth = httpx.BasicAuth(token.get("client_id", ""), token.get("client_secret", ""))
        try:
            resp = await client.post(flow["token_url"], data=data, auth=auth)
        except httpx.HTTPError as exc:
            raise AuthProfileError(f"oauth2 token request gagal: {exc}") from exc
        if resp.status_code >= 400:
            raise AuthProfileError(f"oauth2 token endpoint menolak (HTTP {resp.status_code})")
        try:
            payload = resp.json()
        except ValueError as exc:
            raise AuthProfileError("oauth2 token endpoint tidak mengembalikan JSON") from exc
        access = payload.get("access_token")
        if not access:
            raise AuthProfileError("access_token tidak ada pada respons oauth2")
        self._oauth_token = str(access)
        expires_in = payload.get("expires_in") or 3600
        try:
            self._oauth_expiry = time.monotonic() + max(60.0, float(expires_in) - 30.0)
        except (TypeError, ValueError):
            self._oauth_expiry = time.monotonic() + 3300.0
        header = flow.get("token_header") or "Authorization"
        prefix = flow.get("token_prefix")
        prefix = "Bearer " if prefix is None else prefix
        self._dynamic_headers[header] = f"{prefix}{access}" if prefix else str(access)

    async def _relogin(self) -> None:
        if not self.profile:
            return
        async with self._login_lock:
            if self.profile.get("type") == "form":
                self._dynamic_headers.clear()
                await self._form_login()
            elif self.profile.get("type") == "oauth2_client":
                self._dynamic_headers.clear()
                await self._oauth_login()

    def _needs_relogin(self, resp: httpx.Response) -> bool:
        if not authprofiles.is_dynamic(self.profile):
            return False
        if resp.status_code in (401, 403):
            return True
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("location", "")
            login_url = (self.profile or {}).get("flow", {}).get("login_url", "")
            hint = (self.profile or {}).get("flow", {}).get("login_path_hint") or urlparse(login_url).path
            if loc and (hint and hint in loc or "login" in loc.lower() or "signin" in loc.lower()):
                return True
        return False

    # ------------------------------------------------------------------
    # Request core
    # ------------------------------------------------------------------
    def _check_scope(self, url: str, scope_target: str | None, allow_out_of_scope: bool) -> None:
        if self.scope is None or allow_out_of_scope:
            return
        target = scope_target or url
        ok, reason = self.scope.check(target)
        if not ok:
            raise ScopeError(reason)

    def _count_request(self) -> None:
        if self.max_requests is not None and self.requests_made >= self.max_requests:
            raise RequestBudgetExceeded(f"batas request tercapai ({self.max_requests})")
        self.requests_made += 1

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Any = None,
        headers: dict[str, str] | None = None,
        content: Any = None,
        data: Any = None,
        json: Any = None,
        follow_redirects: bool | None = None,
        allow_out_of_scope: bool = False,
        scope_target: str | None = None,
        timeout: float | None = None,
        retry_on_block: bool = True,
    ) -> httpx.Response:
        self._check_scope(url, scope_target, allow_out_of_scope)
        client = await self._ensure_client()
        await self._prepare_auth()
        url, params = self._apply_query_auth(url, params)

        merged_headers: dict[str, str] = {}
        merged_headers.update(self.extra_headers)
        merged_headers.update(self._dynamic_headers)
        if headers:
            merged_headers.update(headers)

        last_exc: Exception | None = None
        relogin_done = False
        attempt = 0
        while attempt <= self.retries:
            self._count_request()
            await self._limiter.acquire()
            try:
                async with self._sem:
                    resp = await client.request(
                        method.upper(),
                        url,
                        params=params,
                        headers=merged_headers or None,
                        content=content,
                        data=data,
                        json=json,
                        follow_redirects=self.follow_redirects if follow_redirects is None else follow_redirects,
                        timeout=httpx.Timeout(timeout if timeout is not None else self.timeout),
                    )
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_exc = exc
                if attempt >= self.retries:
                    raise
                await asyncio.sleep(min(8.0, (2**attempt) * 0.5) + random.uniform(0, 0.25))
                attempt += 1
                continue

            if self._needs_relogin(resp) and not relogin_done:
                relogin_done = True
                await self._relogin()
                merged_headers.update(self._dynamic_headers)
                # ulangi request yang sama setelah refresh session
                retry_on_block = False
                continue

            if retry_on_block and resp.status_code in (403, 429, 503) and attempt < self.retries:
                retry_after = resp.headers.get("retry-after")
                wait = 0.0
                if retry_after:
                    try:
                        wait = min(30.0, float(retry_after))
                    except ValueError:
                        wait = 0.0
                if wait <= 0:
                    base = 1.0 if resp.status_code != 403 else 1.5
                    wait = min(30.0, base * (2**attempt))
                await asyncio.sleep(wait + random.uniform(0, 0.25))
                attempt += 1
                continue
            return resp

        if last_exc:
            raise last_exc
        raise RuntimeError("request loop selesai tanpa respons")

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("OPTIONS", url, **kwargs)


def client_from_config(
    *,
    scope: ScopeGuard | None = None,
    auth_profile_name: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    **overrides: Any,
) -> HttpClient:
    """Bangun HttpClient dari config scan + auth profile (opsional)."""
    sc = config.load_config().get("scan", {})
    params: dict[str, Any] = {
        "concurrency": sc.get("concurrency", 5),
        "delay": sc.get("delay", 0.5),
        "jitter": sc.get("jitter", 0.3),
        "timeout": sc.get("timeout", 15),
        "retries": sc.get("retries", 2),
        "user_agent": sc.get("user_agent"),
        "proxy": sc.get("proxy") or None,
        "verify": sc.get("verify_tls", True),
        "max_requests": sc.get("max_requests", 1200),
    }
    profile = None
    if auth_profile_name:
        profile = authprofiles.load_profile(auth_profile_name)
        if not profile:
            raise AuthProfileError(f"auth profile '{auth_profile_name}' tidak ditemukan")
    params["scope"] = scope
    params["auth_profile"] = profile
    params["transport"] = transport
    for key, value in overrides.items():
        if value is not None:
            params[key] = value
    return HttpClient(**params)


def plain_client(
    *,
    delay: float = 0.2,
    timeout: float = 15.0,
    retries: int = 1,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_env_proxy: bool = True,
) -> HttpClient:
    """Client tanpa scope untuk sumber pihak ketiga (crt.sh, RDAP, OSV, dll)."""
    return HttpClient(
        concurrency=4,
        delay=delay,
        jitter=0.05,
        timeout=timeout,
        retries=retries,
        transport=transport,
        verify=True,
    )
