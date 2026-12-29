"""URL/asset discovery: Wayback CDX, robots.txt, sitemap.xml."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.http import HttpClient

_SKIP_EXT = re.compile(r"(?i)\.(?:png|jpe?g|gif|webp|svg|ico|woff2?|ttf|eot|mp4|mp3|avi|mov|pdf|zip|gz|rar|7z)(?:$|\?)")


def parse_wayback_json(rows: Any, domain: str | None = None, limit: int = 500) -> list[str]:
    """Parse respons CDX JSON (baris pertama header) → daftar URL unik."""
    out: list[str] = []
    seen: set[str] = set()
    if not isinstance(rows, list):
        return out
    for row in rows[1:] if rows and isinstance(rows[0], list) else rows:
        url = row[0] if isinstance(row, list) and row else (row if isinstance(row, str) else "")
        if not url or url in seen:
            continue
        if domain:
            host = (urlparse(url).hostname or "").lower()
            if host != domain and not host.endswith("." + domain):
                continue
        seen.add(url)
        out.append(url)
        if len(out) >= limit:
            break
    return out


def parse_robots(text: str, base_url: str) -> dict[str, list[str]]:
    """Ambil path Disallow/Allow dan Sitemap dari robots.txt."""
    paths: list[str] = []
    sitemaps: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if not value:
            continue
        if key in ("disallow", "allow") and value not in ("/", "*"):
            if value.startswith(("http://", "https://")):
                paths.append(value)
            else:
                paths.append(urljoin(base_url.rstrip("/") + "/", value.lstrip("/")))
        elif key == "sitemap":
            sitemaps.append(value)
    return {"paths": list(dict.fromkeys(paths)), "sitemaps": list(dict.fromkeys(sitemaps))}


def parse_sitemap(xml_text: str) -> tuple[list[str], list[str]]:
    """Parse sitemap XML → (urls, child_sitemaps). Tahan terhadap XML rusak."""
    urls: list[str] = []
    children: list[str] = []
    try:
        root = ET.fromstring(xml_text.strip().encode("utf-8", errors="replace"))
    except ET.ParseError:
        locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text or "", flags=re.IGNORECASE)
        return locs, []
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1].lower()
        if tag == "loc" and elem.text:
            loc = elem.text.strip()
            if root.tag.rsplit("}", 1)[-1].lower() == "sitemapindex":
                children.append(loc)
            else:
                urls.append(loc)
    return urls, children


async def wayback_urls(domain: str, client: HttpClient, limit: int = 500) -> list[str]:
    try:
        resp = await client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "filter": "statuscode:200",
                "limit": str(limit),
            },
            timeout=30.0,
            allow_out_of_scope=True,
        )
        if resp.status_code != 200:
            return []
        try:
            data = resp.json()
        except ValueError:
            return []
        return parse_wayback_json(data, domain, limit)
    except Exception:
        return []


async def robots_sitemap(base_url: str, client: HttpClient, max_urls: int = 300,
                         log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Ambil robots.txt + sitemap.xml (dan sitemap yang dideklarasikan)."""
    base = base_url.rstrip("/") + "/"
    result: dict[str, Any] = {"paths": [], "sitemaps": [], "urls": []}
    try:
        resp = await client.get(urljoin(base, "robots.txt"))
        if resp.status_code == 200 and "text/html" not in resp.headers.get("content-type", "").lower():
            parsed = parse_robots(resp.text[:200_000], base)
            result["paths"] = parsed["paths"][:max_urls]
            result["sitemaps"] = parsed["sitemaps"][:20]
    except Exception as exc:
        if log:
            log(f"  robots.txt gagal: {exc}")
    if not result["sitemaps"]:
        result["sitemaps"] = [urljoin(base, "sitemap.xml")]
    urls: list[str] = []
    seen_sitemaps: set[str] = set()
    queue = list(result["sitemaps"])
    while queue and len(urls) < max_urls and len(seen_sitemaps) < 10:
        sm = queue.pop(0)
        if sm in seen_sitemaps:
            continue
        seen_sitemaps.add(sm)
        # hanya ambil sitemap dari host yang sama dengan target
        if (urlparse(sm).hostname or "") != (urlparse(base).hostname or ""):
            continue
        try:
            resp = await client.get(sm)
            if resp.status_code != 200:
                continue
            found, children = parse_sitemap(resp.text[:2_000_000])
            for u in found:
                if u not in urls:
                    urls.append(u)
            queue.extend(children[:10])
        except Exception:
            continue
    result["urls"] = urls[:max_urls]
    return result


def filter_interesting_urls(urls: list[str], domain: str | None = None, limit: int = 500) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for u in urls:
        if not isinstance(u, str) or not u.startswith(("http://", "https://")):
            continue
        if _SKIP_EXT.search(u):
            continue
        if domain:
            host = (urlparse(u).hostname or "").lower()
            if host != domain and not host.endswith("." + domain):
                continue
        if u not in seen:
            seen.add(u)
            out.append(u)
        if len(out) >= limit:
            break
    return out
