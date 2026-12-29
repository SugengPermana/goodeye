"""Crawler same-domain: URL, form, parameter, script, fingerprint."""
from __future__ import annotations

import hashlib
import re
from collections import deque
from typing import Any, Callable
from urllib.parse import parse_qsl, urljoin, urlparse, urlunparse

from ...core.http import HttpClient
from ...core.tech import fingerprint

SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tif", ".tiff", ".avif",
    ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".avi", ".mov", ".wmv", ".flv", ".m4a", ".ogg", ".wav", ".webm",
    ".pdf", ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".exe", ".dll", ".msi", ".dmg", ".apk", ".iso", ".bin",
    ".css", ".map",
}
SKIP_SCHEMES = ("mailto:", "javascript:", "tel:", "data:", "ftp:", "sms:", "whatsapp:", "viber:", "callto:", "geo:")
_JS_TYPES = {"", "text/javascript", "application/javascript", "module", "application/json", "text/ecmascript"}


def normalize_url(url: str, base: str | None = None) -> str | None:
    if not url:
        return None
    url = url.strip()
    if url.startswith(SKIP_SCHEMES) or url.startswith("#"):
        return None
    if base:
        url = urljoin(base, url)
    if not url.startswith(("http://", "https://")):
        return None
    try:
        p = urlparse(url)
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname:
        return None
    path = p.path or "/"
    # buang ;jsessionid dsb.
    path = re.sub(r";(?:jsessionid|phpsessid|sid)=[^/?#]*", "", path, flags=re.I)
    return urlunparse((p.scheme, p.netloc.lower(), path, "", p.query, ""))


def has_skip_extension(url: str) -> bool:
    path = urlparse(url).path.lower()
    return any(path.endswith(ext) for ext in SKIP_EXTENSIONS)


def extract_title(html: str) -> str:
    m = re.search(r"(?is)<title[^>]*>(.*?)</title>", html or "")
    if not m:
        return ""
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()[:160]


def _attr(tag, name: str) -> str:
    try:
        val = tag.get(name)
    except Exception:
        return ""
    if isinstance(val, list):
        return " ".join(str(v) for v in val)
    return str(val or "")


def parse_page(html: str, page_url: str) -> dict[str, Any]:
    """Parse satu halaman HTML: links, scripts, forms, params, title."""
    from bs4 import BeautifulSoup

    soup = BeautifulSoup(html or "", "html.parser")
    base_tag = soup.find("base", href=True)
    base = urljoin(page_url, base_tag.get("href")) if base_tag else page_url
    links: list[str] = []
    scripts: list[str] = []
    forms: list[dict[str, Any]] = []
    params: set[str] = set()
    js_inline: list[str] = []

    def add_link(raw: str, *, is_script: bool = False) -> None:
        norm = normalize_url(raw, base)
        if not norm:
            return
        target = scripts if is_script else links
        if norm not in target:
            target.append(norm)

    for tag in soup.find_all(["a", "area", "link", "iframe", "frame", "embed", "source"]):
        href = _attr(tag, "href") or _attr(tag, "src")
        # <link rel=stylesheet/preload> bukan halaman; tetap catat kalau menarik? skip stylesheet
        if tag.name == "link":
            rel = _attr(tag, "rel").lower()
            if "stylesheet" in rel or "icon" in rel or rel == "preload" and _attr(tag, "as") in ("style", "font", "image"):
                continue
        if href:
            add_link(href, is_script=tag.name in ("iframe", "frame", "embed", "source"))
    for tag in soup.find_all("script"):
        src = _attr(tag, "src")
        stype = _attr(tag, "type").lower().strip()
        if src:
            add_link(src, is_script=True)
        elif tag.string and len(tag.string) > 20:
            js_inline.append(tag.string[:200_000])
    for tag in soup.find_all("form"):
        action = normalize_url(_attr(tag, "action") or page_url, base) or page_url
        method = (_attr(tag, "method") or "GET").upper()
        inputs: list[dict[str, str]] = []
        for field in tag.find_all(["input", "select", "textarea", "button"]):
            name = _attr(field, "name")
            if not name:
                continue
            inputs.append({"name": name, "type": _attr(field, "type") or field.name, "value": _attr(field, "value")[:100]})
            params.add(name)
        forms.append({"page": page_url, "action": action, "method": method, "inputs": inputs, "enctype": _attr(tag, "enctype") or ""})
    for tag in soup.find_all(["meta", "a", "link"]):
        if tag.name == "meta" and _attr(tag, "http-equiv").lower() == "refresh":
            m = re.search(r"url=([^;]+)", _attr(tag, "content"), flags=re.I)
            if m:
                add_link(m.group(1).strip("'\""))
    # url() di style inline & atribut onclick dsb.
    for m in re.finditer(r"""(?i)(?:href|src|action|url)\s*[=:]\s*["']([^"'\s<>]{2,300})["']""", html or ""):
        add_link(m.group(1))
    for url in links + scripts:
        q = urlparse(url).query
        for key, _ in parse_qsl(q, keep_blank_values=True):
            params.add(key)
    return {
        "links": links, "scripts": scripts, "forms": forms, "params": sorted(params),
        "title": extract_title(html), "inline_js": js_inline,
        "js_endpoints": extract_js_endpoints("\n".join(js_inline)) if js_inline else [],
    }


_JS_PATH_RE = re.compile(r"""["'`]((?:https?://[^"'`\s<>]+)|(?:/(?:api|v\d+|graphql|rest|auth|admin|internal|static|assets|uploads|user|users|login|logout|register|search|files|download|export|import|health|status|debug|config|webhook)[A-Za-z0-9_\-./{}$:?=&%]*))["'`]""")


def extract_js_endpoints(js: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _JS_PATH_RE.finditer(js or ""):
        val = m.group(1).strip()
        if len(val) < 2 or val in seen:
            continue
        seen.add(val)
        out.append(val)
        if len(out) >= 200:
            break
    return out


def same_host(url: str, host: str) -> bool:
    return (urlparse(url).hostname or "").lower() == host.lower()


def _page_asset(url: str, resp, body: str) -> dict[str, Any]:
    content = resp.content if isinstance(resp.content, (bytes, bytearray)) else body.encode("utf-8", "replace")
    return {
        "kind": "http", "value": url,
        "meta": {
            "status": resp.status_code, "length": len(content), "title": extract_title(body),
            "hash": hashlib.sha256(content[:200_000]).hexdigest()[:16],
            "content_type": (resp.headers.get("content-type") or "").split(";")[0].strip().lower(),
        },
    }


def _resp_body(resp) -> str:
    ctype = (resp.headers.get("content-type") or "").lower()
    if not any(t in ctype for t in ("html", "json", "xml", "javascript", "text/plain")) and ctype:
        return ""
    try:
        return resp.text[:1_500_000]
    except Exception:
        return ""


async def crawl(
    client: HttpClient,
    base_url: str,
    *,
    max_pages: int = 40,
    max_depth: int = 2,
    include_subdomains: bool = False,
    log: Callable[[str], None] | None = None,
    on_page: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Crawl same-domain BFS. Return {pages, urls, forms, params, scripts, js_endpoints, techs, assets}."""
    start = normalize_url(base_url if "://" in base_url else "https://" + base_url)
    if not start:
        raise ValueError(f"URL tidak valid: {base_url}")
    host = (urlparse(start).hostname or "").lower()
    root_domain = ".".join(host.split(".")[-2:]) if host.count(".") >= 1 and not re.fullmatch(r"[\d.]+", host) else host

    def in_scope(url: str) -> bool:
        h = (urlparse(url).hostname or "").lower()
        if h == host:
            return True
        if include_subdomains and (h.endswith("." + root_domain) or h == root_domain):
            return True
        return False

    visited: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(start, 0)])
    pages: list[dict[str, Any]] = []
    urls_found: set[str] = set()
    forms: list[dict[str, Any]] = []
    params: set[str] = set()
    scripts: set[str] = set()
    js_endpoints: set[str] = set()
    techs: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    seen_forms: set[tuple] = set()

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        try:
            resp = await client.get(url, follow_redirects=True)
        except Exception as exc:
            if log:
                log(f"  crawl gagal {url}: {exc}")
            continue
        body = _resp_body(resp)
        final_url = str(resp.url)
        ctype = (resp.headers.get("content-type") or "").lower()
        page = {"url": url, "status": resp.status_code, "length": len(resp.content), "content_type": ctype.split(";")[0], "depth": depth, "title": extract_title(body) if "html" in ctype else ""}
        pages.append(page)
        assets.append(_page_asset(url, resp, body))
        if on_page:
            on_page(page)
        if "html" not in ctype:
            continue
        if not techs and body:
            techs = fingerprint(dict(resp.headers), body)
        parsed = parse_page(body, final_url)
        for p in parsed["params"]:
            params.add(p)
        for s in parsed["scripts"]:
            scripts.add(s)
        for ep in parsed.get("js_endpoints") or []:
            js_endpoints.add(ep)
        for form in parsed["forms"]:
            key = (form["action"], form["method"], tuple(i["name"] for i in form["inputs"]))
            if key not in seen_forms:
                seen_forms.add(key)
                forms.append(form)
        for link in parsed["links"] + parsed["scripts"]:
            if not in_scope(link):
                continue
            urls_found.add(link)
            if link in visited:
                continue
            is_asset = has_skip_extension(link) and link not in parsed["scripts"]
            if is_asset:
                continue
            # hanya ikuti halaman (bukan script) sebagai halaman crawl
            if link in parsed["scripts"]:
                continue
            if depth < max_depth:
                queue.append((link, depth + 1))
        if log:
            log(f"  crawl [{len(pages)}/{max_pages}] {url} → HTTP {resp.status_code}, {len(parsed['links'])} link, {len(parsed['forms'])} form")

    # aset JS (dalam scope) agar perubahan bundle ikut terdeteksi diff
    for script_url in sorted(scripts):
        if in_scope(script_url):
            assets.append({"kind": "js", "value": script_url, "meta": {}})
    if log:
        log(f"  crawl selesai: {len(pages)} halaman, {len(forms)} form, {len(params)} parameter, {len(scripts)} script")
    return {
        "start": start, "host": host, "pages": pages,
        "urls": sorted(urls_found | {p["url"] for p in pages}),
        "forms": forms, "params": sorted(params), "scripts": sorted(scripts),
        "js_endpoints": sorted(js_endpoints), "js_inline": [],
        "techs": techs, "assets": assets,
    }
