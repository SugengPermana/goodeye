"""Scan engine: menjalankan profil scan di atas JobManager.

Alur: CLI/Web → ``manager.submit(...)`` → ``run_job(job)`` → tahap-tahap
sesuai profil (``core/profiles.py``). Setiap tahap dibungkus try/except agar
kegagalan satu modul tidak menggagalkan seluruh scan; ``RequestBudgetExceeded``
menghentikan tahap tersisa. Profil ``nik-scan`` berjalan sepenuhnya offline
tanpa scope dan tanpa lookup jaringan.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable
from urllib.parse import urljoin, urlparse

from .. import config, db
from ..modules.network import banner as banner_mod
from ..modules.network import exposure as exposure_mod
from ..modules.network import portscan as portscan_mod
from ..modules.network import tls as tls_mod
from ..modules.osint import nik as nik_mod
from ..modules.recon import dns as dns_mod
from ..modules.recon import subdomain as subdomain_mod
from ..modules.recon import takeover as takeover_mod
from ..modules.recon import wayback as wayback_mod
from ..modules.recon import whois as whois_mod
from ..modules.vuln import active as active_mod
from ..modules.vuln import blind as blind_mod
from ..modules.vuln import jwt_auth as jwt_mod
from ..modules.vuln import lang_go, lang_js, lang_php, lang_python
from ..modules.vuln import passive as passive_mod
from ..modules.webscan import api_fuzz, content_discovery, crawler, graphql, js_analysis, vhost
from ..plugins.loader import get_store
from . import authprofiles
from . import tech as tech_mod
from . import wordlist as wordlist_mod
from .findings import Finding, coerce_finding
from .http import HttpClient, RequestBudgetExceeded, client_from_config, plain_client
from .jobs import Job, manager
from .logger import get_logger
from .oob import OOBManager
from .profiles import get_profile
from .scope import ScopeError, ScopeGuard, ScopeRule, extract_host, is_ip
from .templates import TemplateError, TemplateRunner

log = get_logger("engine")

_TLS_HINT_WORDS = ("https", "ssl", "tls", "imaps", "pop3s", "smtps", "ldaps", "ftps", "https-alt", "domain-s")
_TLS_PORTS = {443, 465, 636, 853, 989, 990, 992, 993, 994, 995, 2376, 4443, 5061, 6443, 8443, 9443, 10443}


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
def _as_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on", "ya", "aktif"):
        return True
    if text in ("0", "false", "no", "n", "off", "tidak", "nonaktif"):
        return False
    return default


def _as_int(value: Any, default: int | None) -> int | None:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def _as_float(value: Any, default: float | None) -> float | None:
    if value is None or value == "":
        return default
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _as_list(value: Any) -> list[str] | None:
    if value is None or value == "":
        return None
    if isinstance(value, (list, tuple, set)):
        out = [str(v).strip() for v in value if str(v).strip()]
        return out or None
    parts = [p.strip() for p in str(value).split(",") if p.strip()]
    return parts or None


def _normalize_base(url: str) -> str:
    p = urlparse(url)
    if not p.scheme or not p.netloc:
        return url.rstrip("/")
    path = (p.path or "").rstrip("/")
    return f"{p.scheme}://{p.netloc}{path}"


def _parse_target(raw: str) -> dict[str, Any]:
    raw = (raw or "").strip()
    if not raw:
        return {"raw": raw, "host": "", "scheme": "", "authority": "", "base": "", "has_scheme": False}
    if "://" in raw:
        p = urlparse(raw)
        scheme = (p.scheme or "https").lower()
        netloc = p.netloc
        host = (p.hostname or "").lower().rstrip(".")
        path = (p.path or "").rstrip("/")
        base = f"{scheme}://{netloc}{path}"
        return {"raw": raw, "host": host, "scheme": scheme, "authority": netloc, "base": base, "has_scheme": True}
    host = extract_host(raw)
    text = raw.split("/", 1)[0]
    if is_ip(host) and ":" in host and not raw.startswith("["):
        authority = f"[{host}]"
    else:
        authority = text or host
    return {"raw": raw, "host": host, "scheme": "", "authority": authority, "base": "", "has_scheme": False}


def _scope_tokens(raw: Any) -> list[tuple[str, str]]:
    tokens: list[str] = []
    if isinstance(raw, str):
        tokens = [t.strip() for t in raw.split(",")]
    elif isinstance(raw, (list, tuple, set)):
        for item in raw:
            if item is None:
                continue
            tokens.extend(str(item).split(","))
    elif raw:
        tokens = [str(raw)]
    out: list[tuple[str, str]] = []
    for token in (t.strip() for t in tokens):
        if not token:
            continue
        if "://" in token:
            kind = "url"
        elif "/" in token:
            base = token.split("/", 1)[0]
            if not is_ip(base):
                continue
            kind = "cidr"
        elif is_ip(token):
            kind = "ip"
        elif token.startswith("*."):
            kind = "wildcard"
        else:
            kind = "domain"
        try:
            rule = ScopeRule(token, kind).normalized()
        except ValueError:
            continue
        out.append((rule.target, rule.type))
    return out


def _build_guard(engagement: str | None, raw_scope: Any) -> ScopeGuard:
    rules: list[tuple[str, str]] = []
    if engagement:
        rules.extend((r.target, r.type) for r in ScopeGuard.load(engagement).rules)
    rules.extend(_scope_tokens(raw_scope))
    return ScopeGuard(rules, engagement=engagement or None)


def _is_tls_service(port: int, service: str, banner: str = "", product: str = "") -> bool:
    svc = (service or "").lower()
    if port in _TLS_PORTS:
        return True
    if any(word in svc for word in _TLS_HINT_WORDS):
        return True
    blob = f"{banner} {product}".lower()
    return "ssl" in blob or "tls" in blob


# ---------------------------------------------------------------------------
# Konteks scan
# ---------------------------------------------------------------------------
@dataclass
class ScanContext:
    job: Job
    profile: dict[str, Any]
    options: dict[str, Any]
    target: str
    host: str
    authority: str
    guard: ScopeGuard
    client: HttpClient
    plain: HttpClient
    scan_cfg: dict[str, Any] = field(default_factory=dict)
    features: dict[str, Any] = field(default_factory=dict)
    defaults: dict[str, Any] = field(default_factory=dict)
    initial_base: str = ""
    base_url: str = ""
    state: dict[str, Any] = field(default_factory=dict)
    findings_added: int = 0
    assets_added: int = 0
    budget_hit: bool = False
    _oob: OOBManager | None = None
    _seen_findings: set[str] = field(default_factory=set)
    _seen_assets: set[str] = field(default_factory=set)

    def log(self, message: str) -> None:
        self.job.log(message)

    def opt(self, key: str, default: Any = None) -> Any:
        if key in self.options:
            value = self.options[key]
            if value is not None and value != "":
                return value
        return default

    # ---- findings & assets ----
    def add_finding(self, finding: Any) -> None:
        if finding is None:
            return
        try:
            f = finding if isinstance(finding, Finding) else coerce_finding(finding)
        except Exception:  # noqa: BLE001
            return
        raw = f"{f.module}|{f.name}|{f.target}|{f.severity}|{f.cwe}|{f.evidence[:240]}"
        key = hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()
        if key in self._seen_findings:
            return
        self._seen_findings.add(key)
        self.job.add_finding(f)
        self.findings_added += 1

    def add_findings(self, findings: Any) -> None:
        if not findings:
            return
        for f in findings:
            self.add_finding(f)

    def add_asset(self, asset: Any) -> None:
        if isinstance(asset, str):
            asset = {"kind": "asset", "value": asset}
        if not isinstance(asset, dict):
            return
        value = str(asset.get("value") or "").strip()
        kind = str(asset.get("kind") or "asset").strip().lower() or "asset"
        if not value:
            return
        meta = asset.get("meta") if isinstance(asset.get("meta"), dict) else {}
        try:
            meta_sig = json.dumps(meta, sort_keys=True, default=str)
        except Exception:  # noqa: BLE001
            meta_sig = str(meta)
        key = hashlib.sha1(f"{kind}|{value}|{meta_sig}".encode("utf-8", "replace")).hexdigest()
        if key in self._seen_assets:
            return
        self._seen_assets.add(key)
        self.job.add_asset({"kind": kind, "value": value, "meta": meta})
        self.assets_added += 1

    def add_assets(self, assets: Any) -> None:
        if not assets:
            return
        for a in assets:
            self.add_asset(a)

    def in_scope(self, value: str) -> bool:
        if not value:
            return False
        return self.guard.allows_host(extract_host(value))

    def get_oob(self) -> OOBManager:
        if self._oob is None:
            self._oob = OOBManager(scan_id=self.job.id)
        return self._oob

    def mark_budget(self, value: Any) -> None:
        if value:
            self.budget_hit = True


# ---------------------------------------------------------------------------
# Tahap-tahap
# ---------------------------------------------------------------------------
async def stage_dns(ctx: ScanContext) -> None:
    if is_ip(ctx.host):
        ctx.log("  target berupa IP; lookup DNS dilewati")
        return
    timeout = min(_as_float(ctx.opt("dns_timeout"), 5.0) or 5.0, 10.0)
    res = await dns_mod.lookup_domain(ctx.host, timeout=timeout)
    ctx.state["dns"] = res
    ctx.add_assets(res.get("assets") or [])
    records = res.get("records") or {}
    summary = ", ".join(f"{k}={len(v)}" for k, v in records.items()) or "tidak ada record"
    ctx.log(f"  {ctx.host}: {summary}")


async def stage_whois(ctx: ScanContext) -> None:
    info, assets = await whois_mod.whois_assets(ctx.host, ctx.plain)
    if info.get("error"):
        ctx.log(f"  RDAP/WHOIS: {info['error']}")
        return
    ctx.state["whois"] = {
        k: info.get(k)
        for k in ("name", "registrar", "registration", "expiration", "nameservers", "status", "error")
        if info.get(k) is not None
    }
    ctx.add_assets(assets)
    ctx.log(f"  registrar: {info.get('registrar') or '-'} | kedaluwarsa: {info.get('expiration') or '-'} ({len(assets)} aset)")


async def stage_subdomains(ctx: ScanContext) -> None:
    if is_ip(ctx.host):
        ctx.log("  target IP; enumerasi subdomain dilewati")
        return
    passive = _as_bool(ctx.opt("passive_sources"), _as_bool(ctx.features.get("passive_sources"), True))
    brute = _as_bool(ctx.opt("subdomain_brute"), True)
    wl = wordlist_mod.resolve_wordlist("subdomains.txt")
    concurrency = _as_int(ctx.opt("subdomain_concurrency"), _as_int(ctx.defaults.get("subdomain_concurrency"), 30)) or 30
    res = await subdomain_mod.enumerate_subdomains(
        ctx.host,
        ctx.client,
        passive=passive,
        brute=brute,
        wordlist_path=str(wl) if wl else None,
        concurrency=concurrency,
        log=ctx.log,
    )
    subs = [s for s in (res.get("subdomains") or []) if s.get("host") and ctx.guard.allows_host(s["host"])]
    assets: list[dict[str, Any]] = [{"kind": "subdomain", "value": ctx.host, "meta": {"root": True}}]
    for s in subs:
        assets.append({
            "kind": "subdomain",
            "value": s["host"],
            "meta": {"ips": s.get("ips") or [], "sources": s.get("sources") or []},
        })
    ctx.add_assets(assets)
    ctx.state["subdomains"] = subs
    ctx.state["subdomain_sources"] = res.get("sources") or {}
    ctx.log(f"  {len(subs)} subdomain dalam scope (sumber: {res.get('sources') or {}})")


async def stage_takeover(ctx: ScanContext) -> None:
    subs = ctx.state.get("subdomains") or []
    if not subs:
        ctx.log("  tidak ada subdomain untuk dicek takeover")
        return
    limit = _as_int(ctx.opt("takeover_limit"), _as_int(ctx.defaults.get("takeover_limit"), 30)) or 30
    hosts = [s["host"] for s in subs][: max(1, limit)]
    res = await takeover_mod.check_subdomains(
        hosts, ctx.client, concurrency=_as_int(ctx.opt("takeover_concurrency"), 10) or 10, log=ctx.log
    )
    findings = res.get("findings") or []
    ctx.add_findings(findings)
    candidates = [c for c in (res.get("checked") or []) if c.get("candidate")]
    ctx.log(f"  {len(hosts)} subdomain dicek, {len(candidates)} kandidat takeover, {len(findings)} temuan")


async def stage_wayback(ctx: ScanContext) -> None:
    if is_ip(ctx.host):
        return
    limit = _as_int(ctx.opt("wayback_limit"), _as_int(ctx.defaults.get("wayback_limit"), 200)) or 200
    urls = await wayback_mod.wayback_urls(ctx.host, ctx.plain, limit=min(max(limit * 3, limit), 2000))
    interesting = wayback_mod.filter_interesting_urls(urls, ctx.host, limit=limit)
    in_scope = [u for u in interesting if ctx.in_scope(u)]
    ctx.add_assets([{"kind": "url", "value": u, "meta": {"source": "wayback"}} for u in in_scope])
    ctx.state["wayback"] = in_scope
    ctx.log(f"  wayback: {len(urls)} URL mentah, {len(interesting)} menarik, {len(in_scope)} dalam scope")


async def stage_probe(ctx: ScanContext) -> None:
    if ctx.initial_base:
        candidates = [ctx.initial_base]
    else:
        candidates = [f"https://{ctx.authority}", f"http://{ctx.authority}"]
    ctx.base_url = ctx.base_url or candidates[0]
    chosen = ""
    resp: Any = None
    for url in candidates:
        try:
            r = await ctx.client.get(url, follow_redirects=True)
        except RequestBudgetExceeded:
            raise
        except ScopeError as exc:
            ctx.log(f"  probe {url}: {exc}")
            continue
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"  probe {url} gagal: {str(exc)[:160]}")
            continue
        chosen, resp = url, r
        break
    if resp is None:
        ctx.log(f"  target tidak dapat dijangkau via HTTP; base fallback: {ctx.base_url}")
        return
    final_url = str(resp.url)
    base = _normalize_base(final_url)
    ctx.base_url = base
    content = resp.content or b""
    ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
    try:
        body = content[:800_000].decode(resp.encoding or "utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        body = ""
    head = body.lstrip()[:20].lower()
    is_html = "html" in ctype or head.startswith("<!doctype") or head.startswith("<html")
    html = body if is_html else ""
    cookies: dict[str, str] = {}
    for raw in resp.headers.get_list("set-cookie"):
        part = raw.split(";", 1)[0]
        if "=" in part:
            k, _, v = part.partition("=")
            cookies[k.strip()] = v.strip()
    techs = tech_mod.fingerprint(dict(resp.headers), body, cookies=cookies)
    title = crawler.extract_title(html) if html else ""
    sha = hashlib.sha256(content).hexdigest()
    ctx.state["techs"] = techs
    ctx.state["html"] = html
    ctx.state["probe"] = {
        "url": chosen,
        "final_url": final_url,
        "status": resp.status_code,
        "length": len(content),
        "content_type": ctype,
        "title": title,
    }
    assets: list[dict[str, Any]] = [{
        "kind": "http",
        "value": base,
        "meta": {
            "status": resp.status_code,
            "length": len(content),
            "title": title,
            "hash": sha,
            "content_type": ctype,
            "final_url": final_url,
        },
    }]
    for t in techs:
        assets.append({
            "kind": "tech",
            "value": t.get("name") or "unknown",
            "meta": {
                "category": t.get("category") or "",
                "confidence": t.get("confidence") or "",
                "tags": t.get("tags") or [],
                "evidence": t.get("evidence") or [],
            },
        })
    ctx.add_assets(assets)
    names = [t.get("name") for t in techs if t.get("name")]
    ctx.log(f"  HTTP {resp.status_code} di {final_url} ({len(content)} byte) | teknologi: {', '.join(names) or 'tidak terdeteksi'}")


async def stage_robots(ctx: ScanContext) -> None:
    base = ctx.base_url
    max_urls = _as_int(ctx.opt("max_sitemap_urls"), _as_int(ctx.defaults.get("max_sitemap_urls"), 150)) or 150
    res = await wayback_mod.robots_sitemap(base, ctx.client, max_urls=max_urls, log=ctx.log)
    ctx.state["robots"] = res
    assets: list[dict[str, Any]] = []
    for p in (res.get("paths") or [])[:max_urls]:
        if "*" in str(p) or "$" in str(p):
            continue
        assets.append({"kind": "endpoint", "value": urljoin(base + "/", str(p).lstrip("/")), "meta": {"source": "robots.txt"}})
    for u in (res.get("urls") or [])[:max_urls]:
        if ctx.in_scope(u):
            assets.append({"kind": "url", "value": u, "meta": {"source": "sitemap"}})
    ctx.add_assets(assets)
    ctx.log(f"  robots.txt: {len(res.get('paths') or [])} path, sitemap: {len(res.get('urls') or [])} URL")


async def stage_ports(ctx: ScanContext) -> None:
    spec = ctx.opt("ports", ctx.defaults.get("ports") or ctx.scan_cfg.get("ports") or "top1000")
    try:
        ports = portscan_mod.parse_ports(spec)
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"  spesifikasi port tidak valid: {str(exc)[:140]}")
        return
    if not ports:
        ctx.log("  daftar port kosong; dilewati")
        return
    concurrency = _as_int(ctx.opt("port_concurrency"), _as_int(ctx.scan_cfg.get("port_concurrency"), 300)) or 300
    timeout = _as_float(ctx.opt("port_timeout"), _as_float(ctx.scan_cfg.get("port_timeout"), 1.0)) or 1.0
    ctx.log(f"  scan {len(ports)} port pada {ctx.host} (concurrency {concurrency}, timeout {timeout}s)")
    open_ports = await portscan_mod.scan_ports(
        ctx.host, ports, concurrency=concurrency, timeout=timeout, log=ctx.log
    )
    ctx.state["open_ports"] = open_ports
    if not open_ports:
        ctx.log("  tidak ada port terbuka")
        return
    max_banners = _as_int(ctx.opt("max_banners"), _as_int(ctx.defaults.get("max_banners"), 25)) or 25
    banner_timeout = _as_float(ctx.opt("banner_timeout"), 3.0) or 3.0
    services: list[dict[str, Any]] = []
    port_assets: list[dict[str, Any]] = []
    tls_candidates: list[dict[str, Any]] = []
    for idx, item in enumerate(open_ports):
        port = int(item["port"])
        service = str(item.get("service") or "unknown")
        info: dict[str, Any] | None = None
        if idx < max_banners:
            try:
                info = await banner_mod.grab_banner(
                    ctx.host, port, timeout=min(banner_timeout, 3.0), service_hint=service
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                ctx.log(f"  banner {port} gagal: {str(exc)[:100]}")
        meta: dict[str, Any] = {"port": port, "service": (info or {}).get("service") or service}
        if info:
            meta["banner"] = str(info.get("banner") or "")[:200]
            meta["product"] = info.get("product") or ""
        port_assets.append({"kind": "port", "value": f"{ctx.host}:{port}", "meta": meta})
        services.append({
            "port": port,
            "service": meta["service"],
            "product": meta.get("product") or "",
            "banner": meta.get("banner") or "",
        })
        if _is_tls_service(port, str(meta["service"]), str(meta.get("banner") or ""), str(meta.get("product") or "")):
            tls_candidates.append({"port": port, "service": meta["service"]})
    ctx.add_assets(port_assets)
    ctx.state["services"] = services

    # --- TLS ---
    tls_results: list[dict[str, Any]] = []
    tls_timeout = min(_as_float(ctx.opt("tls_timeout"), 6.0) or 6.0, 8.0)
    for cand in tls_candidates[:8]:
        port = int(cand["port"])
        try:
            info = await tls_mod.inspect_tls(ctx.host, port, timeout=tls_timeout)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"  TLS {port} gagal: {str(exc)[:100]}")
            continue
        if not info or not info.get("ok"):
            continue
        tls_results.append(info)
        target = f"{ctx.host}:{port}"
        ctx.add_asset({
            "kind": "tls",
            "value": target,
            "meta": {
                "port": port,
                "protocol": info.get("protocol"),
                "cipher": info.get("cipher"),
                "subject": info.get("subject"),
                "issuer": info.get("issuer"),
                "not_after": info.get("not_after"),
                "days_left": info.get("days_left"),
                "san": info.get("san") or [],
                "sha256": info.get("sha256"),
                "flags": info.get("flags") or [],
            },
        })
        ctx.add_findings(tls_mod.tls_findings(info, target))
    ctx.state["tls"] = tls_results

    # --- Exposure layanan (read-only) ---
    if services:
        res = await exposure_mod.check_exposures(
            ctx.host,
            services,
            default_creds=_as_bool(ctx.opt("default_creds"), _as_bool(ctx.defaults.get("default_creds"), False)),
            log=ctx.log,
            timeout=min(_as_float(ctx.opt("exposure_timeout"), 5.0) or 5.0, 8.0),
        )
        ctx.add_findings(res.get("findings") or [])
        ctx.add_assets(res.get("assets") or [])
        ctx.state["exposure_results"] = res.get("results") or []
    ctx.log(f"  {len(open_ports)} port terbuka; {len(tls_results)} TLS diperiksa")


async def stage_passive(ctx: ScanContext) -> None:
    res = await passive_mod.run_passive(
        ctx.client,
        ctx.base_url,
        check_tls=_as_bool(ctx.opt("check_tls"), _as_bool(ctx.defaults.get("check_tls"), True)),
        check_files=_as_bool(ctx.opt("check_files"), _as_bool(ctx.defaults.get("check_files"), True)),
        check_cors_enabled=_as_bool(ctx.opt("check_cors"), _as_bool(ctx.defaults.get("check_cors"), True)),
        log=ctx.log,
    )
    ctx.add_findings(res.get("findings") or [])
    ctx.add_assets(res.get("assets") or [])
    details = res.get("details") or {}
    ctx.state["passive"] = details
    ctx.mark_budget(details.get("budget_hit"))


async def stage_crawl(ctx: ScanContext) -> None:
    base = ctx.base_url
    max_pages = _as_int(ctx.opt("max_pages"), _as_int(ctx.scan_cfg.get("max_pages"), 40)) or 40
    max_depth = _as_int(ctx.opt("max_depth"), _as_int(ctx.scan_cfg.get("max_depth"), 2))
    if max_depth is None:
        max_depth = 2
    res = await crawler.crawl(ctx.client, base, max_pages=max_pages, max_depth=max_depth, log=ctx.log)
    ctx.add_assets(res.get("assets") or [])
    for ep in res.get("js_endpoints") or []:
        ep_s = str(ep)
        u = ep_s if ep_s.startswith(("http://", "https://")) else urljoin(base + "/", ep_s.lstrip("/"))
        if ctx.in_scope(u):
            ctx.add_asset({"kind": "endpoint", "value": u, "meta": {"source": "crawl:js"}})
    for p in res.get("params") or []:
        ctx.add_asset({"kind": "param", "value": str(p), "meta": {"source": "crawl"}})
    ctx.state["crawl_data"] = res
    scripts = [s for s in (res.get("scripts") or []) if isinstance(s, str)]
    ctx.state["js_urls"] = scripts
    existing_techs = ctx.state.get("techs") or []
    if not existing_techs and res.get("techs"):
        ctx.state["techs"] = res["techs"]
    elif res.get("techs"):
        names = {t.get("name") for t in existing_techs}
        for t in res["techs"]:
            if t.get("name") not in names:
                existing_techs.append(t)
    ctx.log(
        f"  {len(res.get('pages') or [])} halaman, {len(res.get('urls') or [])} URL, "
        f"{len(res.get('forms') or [])} form, {len(res.get('params') or [])} parameter, {len(scripts)} script"
    )


async def stage_discover(ctx: ScanContext) -> None:
    base = ctx.base_url
    techs = ctx.state.get("techs") or []
    wordlists = tech_mod.wordlist_files(techs) or ["paths-common.txt"]
    limit = _as_int(ctx.opt("wordlist_limit"), _as_int(ctx.scan_cfg.get("wordlist_limit"), 250)) or 250
    concurrency = _as_int(ctx.opt("discover_concurrency"), 8) or 8
    recurse = _as_int(ctx.opt("recurse_depth"), _as_int(ctx.defaults.get("recurse_depth"), 0)) or 0
    res = await content_discovery.discover_content(
        ctx.client,
        base,
        techs=techs,
        wordlists=wordlists,
        limit=limit,
        concurrency=concurrency,
        recurse_depth=recurse,
        log=ctx.log,
    )
    ctx.add_assets(res.get("assets") or [])
    ctx.add_findings(content_discovery.content_discovery_findings(res, base))
    ctx.state["discovery"] = {
        "base": res.get("base"),
        "tested": res.get("tested"),
        "found": len(res.get("found") or []),
        "wordlists": res.get("wordlists") or [],
        "extensions": res.get("extensions") or [],
    }
    ctx.log(
        f"  {res.get('tested', 0)} path diuji, {len(res.get('found') or [])} ditemukan "
        f"(wordlist: {', '.join(res.get('wordlists') or []) or '-'})"
    )


async def stage_vhost(ctx: ScanContext) -> None:
    if is_ip(ctx.host):
        ctx.log("  target IP; vhost discovery dilewati")
        return
    limit = _as_int(ctx.opt("vhost_limit"), 120) or 120
    res = await vhost.discover_vhosts(
        ctx.client,
        ctx.base_url,
        wordlist_name="subdomains.txt",
        limit=limit,
        concurrency=_as_int(ctx.opt("vhost_concurrency"), 8) or 8,
        log=ctx.log,
    )
    ctx.add_assets(res.get("assets") or [])
    ctx.add_findings(vhost.vhost_findings(res, ctx.base_url))
    ctx.state["vhosts"] = {k: res.get(k) for k in ("domain", "tested", "found", "note") if k in res}
    note = f" ({res['note']})" if res.get("note") else ""
    ctx.log(f"  {res.get('tested', 0)} kandidat vhost diuji, {len(res.get('found') or [])} ditemukan{note}")


async def stage_js(ctx: ScanContext) -> None:
    base = ctx.base_url
    js_urls = ctx.state.get("js_urls") or None
    max_files = _as_int(ctx.opt("js_max_files"), 20) or 20
    res = await js_analysis.analyze_js(
        ctx.client,
        base_url=base,
        js_urls=js_urls,
        page_url=base,
        max_files=max_files,
        scan_maps=_as_bool(ctx.opt("scan_sourcemaps"), True),
        log=ctx.log,
    )
    ctx.add_assets(res.get("assets") or [])
    ctx.add_findings(js_analysis.js_findings(res, base))
    ctx.mark_budget(res.get("budget_hit"))
    ctx.state["js"] = {
        "files": len(res.get("files") or []),
        "endpoints": len(res.get("endpoints") or []),
        "secrets": len(res.get("secrets") or []),
        "sourcemaps": len(res.get("sourcemaps") or []),
    }
    ctx.log(
        f"  {len(res.get('files') or [])} file JS, {len(res.get('endpoints') or [])} endpoint, "
        f"{len(res.get('secrets') or [])} kandidat secret, {len(res.get('sourcemaps') or [])} source map"
    )


async def stage_graphql(ctx: ScanContext) -> None:
    base = ctx.base_url
    res = await graphql.run_graphql(
        ctx.client, base, fuzz=True, max_queries=_as_int(ctx.opt("graphql_max_queries"), 12) or 12, log=ctx.log
    )
    ctx.add_assets(res.get("assets") or [])
    ctx.add_findings(graphql.graphql_findings(res, base))
    ctx.mark_budget(res.get("budget_hit"))
    eps = res.get("endpoints") or []
    ctx.state["graphql"] = {
        "endpoints": [e.get("url") for e in eps if isinstance(e, dict)],
        "budget_hit": bool(res.get("budget_hit")),
    }
    ctx.log(f"  {len(eps)} endpoint GraphQL terdeteksi")


async def stage_api(ctx: ScanContext) -> None:
    base = ctx.base_url
    allow_write = _as_bool(ctx.opt("allow_write"), _as_bool(ctx.defaults.get("allow_write"), False))
    res = await api_fuzz.run_api_fuzz(
        ctx.client,
        base,
        spec_url=(ctx.opt("spec_url") or None),
        allow_write=allow_write,
        max_endpoints=_as_int(ctx.opt("api_max_endpoints"), 60) or 60,
        hidden_params=_as_bool(ctx.opt("hidden_params"), _as_bool(ctx.defaults.get("hidden_params"), True)),
        content_types=_as_bool(ctx.opt("content_types"), _as_bool(ctx.defaults.get("content_types"), True)),
        log=ctx.log,
    )
    ctx.add_assets(res.get("assets") or [])
    ctx.add_findings(api_fuzz.api_fuzz_findings(res, base))
    ctx.mark_budget(res.get("budget_hit"))
    ctx.state["api"] = {
        "source": res.get("source") or "",
        "endpoints": len(res.get("endpoints") or []),
        "spec_url": res.get("discovered_spec_url") or "",
        "allow_write": allow_write,
    }
    ctx.log(
        f"  sumber {res.get('source') or '-'}; {len(res.get('endpoints') or [])} endpoint, "
        f"{len(res.get('probes') or [])} probe"
    )


async def stage_templates(ctx: ScanContext) -> None:
    base = ctx.base_url
    store = get_store()
    try:
        store.load_all()
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"  gagal memuat template: {str(exc)[:160]}")
        return
    items = store.list_templates(enabled_only=True)
    if not items:
        ctx.log("  tidak ada template aktif")
        return
    allow_intrusive = _as_bool(
        ctx.opt("allow_intrusive"),
        _as_bool(ctx.defaults.get("allow_intrusive"), _as_bool(ctx.scan_cfg.get("allow_intrusive_templates"), False)),
    )
    max_requests = _as_int(
        ctx.opt("template_max_requests"), _as_int(ctx.scan_cfg.get("max_template_requests"), 200)
    ) or 200
    try:
        oob_mgr: OOBManager | None = ctx.get_oob()
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"  OOB manager tidak tersedia: {str(exc)[:120]}")
        oob_mgr = None
    runner = TemplateRunner(
        ctx.client,
        oob_manager=oob_mgr,
        oob_wait=_as_float(ctx.opt("oob_wait"), _as_float(ctx.defaults.get("oob_wait"), 8.0)) or 8.0,
        allow_intrusive=allow_intrusive,
        max_requests=max_requests,
        scan_id=ctx.job.id,
        log=ctx.log,
    )
    ran = 0
    skipped = 0
    hits = 0
    for item in items:
        tid = item.get("id") if isinstance(item, dict) else None
        if not tid:
            continue
        tpl = store.get(tid)
        if not tpl:
            continue
        try:
            findings = await runner.run(tpl, base)
        except TemplateError as exc:
            skipped += 1
            ctx.log(f"  template {tid} dilewati: {str(exc)[:120]}")
            continue
        except RequestBudgetExceeded:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"  template {tid} gagal: {str(exc)[:120]}")
            continue
        ran += 1
        if findings:
            hits += len(findings)
            ctx.add_findings(findings)
    ctx.log(f"  {ran} template dijalankan, {skipped} dilewati, {hits} temuan")


async def stage_active(ctx: ScanContext) -> None:
    base = ctx.base_url
    res = await active_mod.run_active(
        ctx.client,
        base,
        crawl_data=ctx.state.get("crawl_data"),
        params=ctx.opt("params"),
        urls=_as_list(ctx.opt("urls")),
        time_based=_as_bool(ctx.opt("time_based"), _as_bool(ctx.defaults.get("time_based"), True)),
        max_params=_as_int(ctx.opt("active_max_params"), _as_int(ctx.defaults.get("max_params"), 12)) or 12,
        max_points=_as_int(ctx.opt("active_max_points"), _as_int(ctx.defaults.get("max_points"), 12)) or 12,
        log=ctx.log,
    )
    findings = res.get("findings") or []
    ctx.add_findings(findings)
    ctx.add_assets(res.get("assets") or [])
    details = res.get("details") or {}
    ctx.state["active_points"] = details.get("points") or []
    ctx.mark_budget(details.get("budget_hit"))
    ctx.log(f"  {len(ctx.state['active_points'])} injection point diuji, {len(findings)} temuan")


async def stage_blind(ctx: ScanContext) -> None:
    if not _as_bool(ctx.opt("blind"), _as_bool(ctx.defaults.get("blind"), False)):
        ctx.log("  blind OOB nonaktif (blind=false); dilewati")
        return
    try:
        oob_mgr = ctx.get_oob()
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"  OOB manager gagal dibuat: {str(exc)[:160]}")
        return
    res = await blind_mod.run_blind(
        ctx.client,
        ctx.base_url,
        injection_points=ctx.state.get("active_points") or None,
        oob_manager=oob_mgr,
        scan_id=ctx.job.id,
        wait=_as_float(ctx.opt("oob_wait"), _as_float(ctx.defaults.get("oob_wait"), 8.0)) or 8.0,
        vectors=_as_list(ctx.opt("blind_vectors")),
        max_points=_as_int(ctx.opt("blind_max_points"), 6) or 6,
        common_params=_as_bool(ctx.opt("blind_common_params"), True),
        log=ctx.log,
    )
    err = str(res.get("error") or "")
    if err:
        ctx.log(f"  blind OOB: {err}")
    findings = res.get("findings") or []
    ctx.add_findings(findings)
    ctx.mark_budget(res.get("budget_hit"))
    ctx.state["blind"] = {
        "session": res.get("session"),
        "probes": len(res.get("probes") or []),
        "interactions_count": int(res.get("interactions_count") or 0),
        "error": err,
        "vectors": res.get("vectors") or [],
    }
    ctx.log(
        f"  {len(res.get('probes') or [])} probe OOB terkirim, "
        f"{int(res.get('interactions_count') or 0)} interaksi tertangkap"
    )


async def stage_lang(ctx: ScanContext) -> None:
    techs = ctx.state.get("techs") or []
    runners: tuple[tuple[str, Callable[..., Awaitable[dict[str, Any]]]], ...] = (
        ("php", lang_php.run_php),
        ("js", lang_js.run_js),
        ("go", lang_go.run_go),
        ("python", lang_python.run_python),
    )
    for label, fn in runners:
        try:
            res = await fn(ctx.client, ctx.base_url, techs=techs, log=ctx.log)
        except RequestBudgetExceeded:
            raise
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            ctx.log(f"  {label} checks gagal: {str(exc)[:140]}")
            continue
        if not res:
            continue
        details = res.get("details") or {}
        if details.get("skipped"):
            ctx.log(f"  {label}: dilewati ({details.get('reason') or 'stack tidak cocok'})")
            continue
        ctx.add_assets(res.get("assets") or [])
        ctx.add_findings(res.get("findings") or [])
        if details.get("budget_hit"):
            ctx.budget_hit = True
            ctx.log(f"  {label}: budget request tercapai")


async def stage_jwt(ctx: ScanContext) -> None:
    name = ctx.options.get("auth_profile")
    if not name:
        ctx.log("  tanpa auth profile; pemeriksaan JWT dilewati")
        return
    try:
        prof = authprofiles.load_profile(str(name))
    except Exception as exc:  # noqa: BLE001
        ctx.log(f"  gagal memuat auth profile: {str(exc)[:120]}")
        return
    if not prof:
        ctx.log(f"  auth profile '{name}' tidak ditemukan; JWT dilewati")
        return
    headers = prof.get("headers") or {}
    token = ""
    for k, v in headers.items():
        if str(k).lower() == "authorization" and isinstance(v, str):
            val = v.strip()
            token = val[7:].strip() if val.lower().startswith("bearer ") else val
            break
    if not token:
        ctx.log("  auth profile tidak memuat Authorization Bearer token; JWT dilewati")
        return
    res = await jwt_mod.run_jwt(ctx.client, token, test_url=ctx.base_url, log=ctx.log)
    analysis = res.get("analysis") or {}
    findings = res.get("findings") or []
    ctx.add_findings(findings)
    weak = res.get("weak_secret") or {}
    ctx.state["jwt"] = {
        "valid": bool(analysis.get("valid")),
        "alg": analysis.get("alg") or "",
        "issues": len(analysis.get("issues") or []),
        "weak_secret_found": bool(weak.get("found") if isinstance(weak, dict) else weak),
        "live_tests": res.get("live_tests") or {},
    }
    ctx.log(
        f"  JWT: alg {analysis.get('alg') or '-'}, {len(analysis.get('issues') or [])} isu, {len(findings)} temuan"
    )


_STAGES: dict[str, Callable[[ScanContext], Awaitable[None]]] = {
    "dns": stage_dns,
    "whois": stage_whois,
    "subdomains": stage_subdomains,
    "takeover": stage_takeover,
    "wayback": stage_wayback,
    "ports": stage_ports,
    "probe": stage_probe,
    "robots": stage_robots,
    "passive": stage_passive,
    "crawl": stage_crawl,
    "discover": stage_discover,
    "vhost": stage_vhost,
    "js": stage_js,
    "graphql": stage_graphql,
    "api": stage_api,
    "templates": stage_templates,
    "active": stage_active,
    "blind": stage_blind,
    "lang": stage_lang,
    "jwt": stage_jwt,
}


# ---------------------------------------------------------------------------
# NIK (offline)
# ---------------------------------------------------------------------------
def _collect_nik_items(options: dict[str, Any]) -> list[Any]:
    raw: Any = options.get("nik_items")
    if raw in (None, "", [], ()):
        raw = options.get("items")
    items: list[Any] = []
    if isinstance(raw, str):
        items = [ln.strip() for ln in raw.splitlines() if ln.strip()]
    elif isinstance(raw, (list, tuple)):
        items = list(raw)
    if not items and options.get("nik"):
        items = [{"nik": options.get("nik"), "name": options.get("name") or options.get("nama") or ""}]
    return items


async def _run_nik(job: Job, profile: dict[str, Any]) -> None:
    options = dict(job.options or {})
    items = _collect_nik_items(options)
    if not items:
        raise ValueError("tidak ada NIK yang diberikan (gunakan nik_items / items / nik)")
    job.log(f"▶ [nik] Analisis {len(items)} entri NIK secara offline (tanpa lookup jaringan)")
    batch = nik_mod.scan_nik_batch(items)
    results = batch.get("results") or []
    if not results:
        raise ValueError("daftar NIK kosong")

    # --- aset (diabaikan oleh diff) ---
    for r in results:
        value = str(r.get("nik") or "")
        if not value:
            continue
        job.add_asset({
            "kind": "nik",
            "value": value,
            "meta": {
                "name": r.get("name") or "",
                "name_source": r.get("name_source") or "",
                "valid": bool(r.get("valid")),
                "gender": r.get("gender") or "",
                "birth_date": r.get("birth_date") or "",
                "age": r.get("age"),
                "province": (r.get("province") or {}).get("name") or "",
                "regency": (r.get("regency") or {}).get("name") or "",
                "district": (r.get("district") or {}).get("name") or "",
                "errors": r.get("errors") or [],
                "warnings": r.get("warnings") or [],
            },
        })

    # --- ringkasan finding (info) ---
    gender_counts = batch.get("gender") or {}
    lines = [
        f"Total entri: {batch['total']} · valid: {batch['valid']} · tidak valid: {batch['invalid']} · duplikat: {batch['duplicates']}",
        f"Jenis kelamin: Laki-laki {gender_counts.get('Laki-laki', 0)} · Perempuan {gender_counts.get('Perempuan', 0)}",
    ]
    by_province = batch.get("by_province") or {}
    if by_province:
        top = list(by_province.items())[:12]
        lines.append("Sebaran provinsi: " + ", ".join(f"{k} ({v})" for k, v in top))
        if len(by_province) > 12:
            lines.append(f"  … dan {len(by_province) - 12} provinsi lainnya")
    invalid_items = [r for r in results if not r.get("valid")]
    if invalid_items:
        lines.append("Entri tidak valid:")
        for r in invalid_items[:25]:
            label = f" ({r['name']})" if r.get("name") else ""
            reason = "; ".join(r.get("errors") or []) or "tidak valid"
            lines.append(f"  - {r.get('nik') or '(kosong)'}{label}: {reason}")
        if len(invalid_items) > 25:
            lines.append(f"  … dan {len(invalid_items) - 25} entri lainnya")
    dup = batch.get("duplicates") or 0
    if dup:
        lines.append(f"Duplikat: {dup} NIK muncul lebih dari sekali.")
    lines.append(
        "Nama pemilik NIK tidak dapat diverifikasi dari sumber publik; nama yang tampil adalah label dari input pengguna."
    )
    summary = (
        f"Analisis NIK: {batch['valid']}/{batch['total']} valid "
        f"({batch['invalid']} tidak valid, {batch['duplicates']} duplikat)"
    )
    job.add_finding(Finding(
        target=str(job.target or "NIK"),
        module="osint/nik",
        name=summary,
        severity="info",
        confidence="high",
        evidence="\n".join(lines),
        remediation=(
            "Perlakukan NIK sebagai data pribadi: batasi akses, jangan unggah ke layanan pihak ketiga, "
            "dan verifikasi identitas hanya melalui kanal resmi (Dukcapil)."
        ),
        cwe="",
    ))

    # --- simpan hasil batch ke options (live & DB) agar API/UI bisa membacanya ---
    job.options["_nik_result"] = batch
    try:
        db.execute("UPDATE scans SET options_json=? WHERE id=?", (db.dumps(job.options), job.id))
    except Exception as exc:  # noqa: BLE001
        job.log(f"  peringatan: gagal menyimpan hasil NIK ke database: {str(exc)[:120]}")

    job.log(
        f"✓ [nik] selesai: {batch['valid']}/{batch['total']} valid, {batch['invalid']} tidak valid, "
        f"{batch['duplicates']} duplikat"
    )
    job.log(
        f"  Jenis kelamin: Laki-laki {gender_counts.get('Laki-laki', 0)} · "
        f"Perempuan {gender_counts.get('Perempuan', 0)}"
    )
    if invalid_items:
        job.log(f"  {len(invalid_items)} entri tidak valid — lihat hasil untuk detail.")
    job.log(
        "  Catatan: nama pemilik NIK tidak dapat diverifikasi dari sumber publik; "
        "nama hanyalah label dari input pengguna."
    )


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
async def run_job(job: Job) -> None:
    profile_name = (job.profile or "").strip().lower()
    profile = get_profile(profile_name)
    if profile is None:
        raise ValueError(f"scan profile tidak dikenal: {job.profile!r}")
    if profile_name == "nik-scan" or profile.get("offline"):
        await _run_nik(job, profile)
        return

    cfg = config.load_config()
    scan_cfg = cfg.get("scan") or {}
    features = cfg.get("features") or {}
    defaults = profile.get("defaults") or {}
    options = dict(job.options or {})

    parsed = _parse_target(job.target)
    host = parsed["host"]
    if not host:
        raise ValueError(f"target tidak valid: {job.target!r}")

    guard = _build_guard(job.engagement, options.get("scope"))
    allowed, reason = guard.check(job.target)
    if not allowed:
        raise ScopeError(reason)

    kwargs: dict[str, Any] = {}
    for key in ("delay", "timeout", "jitter"):
        val = _as_float(options.get(key), None)
        if val is not None:
            kwargs[key] = val
    for key in ("retries", "concurrency", "max_requests"):
        val = _as_int(options.get(key), None)
        if val is not None:
            kwargs[key] = val

    auth_name: str | None = None
    raw_auth = options.get("auth_profile")
    if isinstance(raw_auth, str) and raw_auth.strip():
        auth_name = raw_auth.strip()

    client = client_from_config(scope=guard, auth_profile_name=auth_name, **kwargs)
    plain_timeout = min(_as_float(scan_cfg.get("timeout"), 15.0) or 15.0, 20.0)
    plain = plain_client(delay=0.1, timeout=plain_timeout, retries=1)

    ctx = ScanContext(
        job=job,
        profile=profile,
        options=options,
        target=job.target,
        host=host,
        authority=parsed["authority"],
        guard=guard,
        client=client,
        plain=plain,
        scan_cfg=scan_cfg,
        features=features,
        defaults=defaults,
        initial_base=parsed["base"],
        base_url=parsed["base"],
    )

    job.log(
        f"Profil {profile_name} ({profile.get('label')}) · target {job.target} · "
        f"scope {len(guard)} aturan" + (f" · auth '{auth_name}'" if auth_name else "")
    )
    try:
        for stage_name in profile.get("steps") or []:
            if ctx.budget_hit:
                break
            fn = _STAGES.get(stage_name)
            if fn is None:
                job.log(f"⚠ tahap tidak dikenal: {stage_name} (dilewati)")
                continue
            before_f = ctx.findings_added
            before_a = ctx.assets_added
            started = time.monotonic()
            job.log(f"▶ [{stage_name}]")
            try:
                await fn(ctx)
            except RequestBudgetExceeded:
                ctx.budget_hit = True
                job.log(f"⚠ [{stage_name}] batas request ({client.max_requests}) tercapai; tahap dihentikan.")
                break
            except ScopeError as exc:
                job.log(f"✗ [{stage_name}] scope: {exc}")
                continue
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                job.log(f"✗ [{stage_name}] gagal: {type(exc).__name__}: {str(exc)[:240]}")
                log.debug("stage %s gagal: %s", stage_name, traceback.format_exc())
                continue
            elapsed = time.monotonic() - started
            job.log(
                f"✓ [{stage_name}] {elapsed:.1f}s "
                f"(+{ctx.findings_added - before_f} temuan, +{ctx.assets_added - before_a} aset)"
            )
        if ctx.budget_hit:
            job.log("⚠ Sebagian tahap dilewati karena batas request.")
        job.log(f"Scan selesai: {job.findings_count} temuan, {job.assets_count} aset.")
    finally:
        for c in (ctx.client, ctx.plain):
            try:
                await c.aclose()
            except Exception:  # noqa: BLE001
                pass


def configure_engine() -> None:
    """Daftarkan ``run_job`` sebagai runner global JobManager."""
    manager.set_runner(run_job)


# Otomatis terpasang saat modul diimpor; aman dipanggil ulang.
configure_engine()
