"""Analisis JavaScript: endpoint extraction, secret scanning, source map (.map) exposure."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from ..osint.github_secrets import matches_to_findings, scan_text
from .crawler import extract_js_endpoints, normalize_url

_SCRIPT_RE = re.compile(r"""(?is)<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']""")
_SOURCEMAP_RE = re.compile(r"""(?im)(?://[#@]\s*sourceMappingURL=([^\s'"]+)|/\*[#@]\s*sourceMappingURL=([^\s*'"]+)\s*\*/)""")
_GRAPHQL_HINT_RE = re.compile(r"""(?i)["'`]((?:https?://[^"'`\s]+)?/[A-Za-z0-9_\-./]*graphql[A-Za-z0-9_\-./]*)["'`]""")
_ABS_URL_RE = re.compile(r"""["'`](https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,300})["'`]""")
_FETCH_CALL_RE = re.compile(r"""(?i)\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete))?|\.open)\s*\(\s*["'`]([^"'`]{2,300})["'`]""")
_WEBPACK_CHUNK_RE = re.compile(r"""(?i)["'`]([^"'`]*?\.(?:js|mjs|chunk\.js)(?:\?[^"'`]*)?)["'`]""")
_MAX_TEXT = 2_000_000


def extract_script_urls(html: str, page_url: str) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for m in _SCRIPT_RE.finditer(html or ""):
        norm = normalize_url(m.group(1), page_url)
        if norm and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def find_sourcemap_url(js_text: str, js_url: str) -> str | None:
    m = None
    for m in _SOURCEMAP_RE.finditer(js_text or ""):
        break
    if not m:
        return None
    raw = (m.group(1) or m.group(2) or "").strip()
    if not raw or raw.startswith("data:"):
        return None
    return urljoin(js_url, raw)


def parse_sourcemap(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return {"valid": False}
    if not isinstance(data, dict):
        return {"valid": False}
    sources = data.get("sources") or []
    contents = data.get("sourcesContent") or []
    return {
        "valid": True,
        "version": data.get("version"),
        "sources": [str(s) for s in sources[:200]],
        "sources_count": len(sources),
        "has_sources_content": bool(contents),
        "sources_content_count": len([c for c in contents if c]) if isinstance(contents, list) else 0,
        "file": data.get("file") or "",
        "names_count": len(data.get("names") or []),
    }


def extract_endpoints_from_js(js: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()

    def add(val: str) -> None:
        val = (val or "").strip()
        if 2 <= len(val) <= 400 and val not in seen:
            seen.add(val)
            found.append(val)

    for v in extract_js_endpoints(js):
        add(v)
    for m in _FETCH_CALL_RE.finditer(js or ""):
        add(m.group(1))
    for m in _GRAPHQL_HINT_RE.finditer(js or ""):
        add(m.group(1))
    for m in _ABS_URL_RE.finditer(js or ""):
        add(m.group(1))
    for m in _WEBPACK_CHUNK_RE.finditer(js or ""):
        v = m.group(1)
        if "/" in v or v.endswith((".js", ".mjs")):
            add(v)
    return found[:300]


def analyze_js_text(text: str, url: str) -> dict[str, Any]:
    text = (text or "")[:_MAX_TEXT]
    matches = scan_text(text, source="webscan/js", location=url)
    return {
        "endpoints": extract_endpoints_from_js(text),
        "secrets": matches,
        "sourcemap_url": find_sourcemap_url(text, url),
        "graphql_hints": [e for e in extract_endpoints_from_js(text) if "graphql" in e.lower()][:20],
    }


async def fetch_script(
    client: HttpClient,
    js_url: str,
    *,
    scan_maps: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Ambil satu file JS (dalam scope client) + analisis + coba source map."""
    try:
        resp = await client.get(js_url, follow_redirects=True)
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        return {"url": js_url, "status": 0, "error": str(exc)[:200], "endpoints": [], "secrets": [], "sourcemap": None}
    text = ""
    if 200 <= resp.status_code < 300:
        try:
            text = resp.text[:_MAX_TEXT]
        except Exception:
            text = ""
    item: dict[str, Any] = {
        "url": js_url,
        "final_url": str(resp.url),
        "status": resp.status_code,
        "length": len(resp.content),
        "content_type": (resp.headers.get("content-type") or "").split(";")[0].strip().lower(),
        "endpoints": [],
        "secrets": [],
        "sourcemap": None,
        "graphql_hints": [],
    }
    if not text:
        return item
    analysis = analyze_js_text(text, js_url)
    item.update(analysis)
    map_url = analysis.get("sourcemap_url")
    if scan_maps and map_url:
        map_info: dict[str, Any] = {"url": map_url, "exposed": False}
        try:
            mresp = await client.get(map_url, follow_redirects=True)
        except RequestBudgetExceeded:
            raise
        except Exception as exc:
            map_info["error"] = str(exc)[:200]
            mresp = None
        if mresp is not None:
            map_info["status"] = mresp.status_code
            ctype = (mresp.headers.get("content-type") or "").lower()
            looking_json = "json" in ctype or (mresp.text or "").lstrip().startswith("{")
            if mresp.status_code == 200 and looking_json:
                parsed = parse_sourcemap(mresp.text)
                if parsed.get("valid"):
                    map_info.update({"exposed": True, **parsed})
                    map_secrets = scan_text(mresp.text[:_MAX_TEXT], source="webscan/sourcemap", location=map_url)
                    if map_secrets:
                        existing = {(s.get("secret_type"), s.get("masked")) for s in item["secrets"]}
                        for s in map_secrets:
                            if (s.get("secret_type"), s.get("masked")) not in existing:
                                item["secrets"].append(s)
                    if log:
                        log(f"  source map TEREKSPOS: {map_url} ({parsed.get('sources_count')} sumber, sourcesContent={parsed.get('has_sources_content')})")
                else:
                    map_info["note"] = "respons 200 tetapi bukan source map valid"
            elif log:
                log(f"  source map tidak terekspos: {map_url} (HTTP {mresp.status_code})")
        item["sourcemap"] = map_info
    return item


async def analyze_js(
    client: HttpClient,
    *,
    base_url: str | None = None,
    js_urls: list[str] | None = None,
    html: str | None = None,
    page_url: str | None = None,
    max_files: int = 25,
    scan_maps: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Ambil & analisis banyak JS. js_urls eksplisit atau diekstrak dari HTML/base_url."""
    urls: list[str] = []
    page = page_url or base_url
    if js_urls:
        for u in js_urls:
            norm = normalize_url(u, page) if page else (normalize_url(u) or u)
            if norm and norm not in urls:
                urls.append(norm)
    if html and page:
        for u in extract_script_urls(html, page):
            if u not in urls:
                urls.append(u)
    if not urls and base_url:
        # fallback: fetch halaman awal untuk menemukan script
        try:
            resp = await client.get(base_url, follow_redirects=True)
            if resp.status_code < 400:
                for u in extract_script_urls(resp.text[:1_000_000], str(resp.url)):
                    if u not in urls:
                        urls.append(u)
        except Exception as exc:
            if log:
                log(f"  js_analysis: gagal fetch halaman awal: {exc}")
    if max_files:
        urls = urls[: int(max_files)]
    files: list[dict[str, Any]] = []
    budget_hit = False
    for u in urls:
        if budget_hit:
            break
        try:
            item = await fetch_script(client, u, scan_maps=scan_maps, log=log)
        except RequestBudgetExceeded:
            budget_hit = True
            if log:
                log("  js_analysis: budget request tercapai")
            break
        files.append(item)
        if log and item.get("status"):
            log(f"  js {u} → HTTP {item['status']} ({item['length']} B, {len(item['endpoints'])} endpoint, {len(item['secrets'])} secret)")

    endpoints: list[str] = []
    secrets: list[dict[str, Any]] = []
    sourcemaps: list[dict[str, Any]] = []
    seen_ep: set[str] = set()
    seen_sec: set[tuple[str, str, str]] = set()
    for f in files:
        for e in f.get("endpoints") or []:
            if e not in seen_ep:
                seen_ep.add(e)
                endpoints.append(e)
        for s in f.get("secrets") or []:
            key = (s.get("secret_type", ""), s.get("location", ""), s.get("masked", ""))
            if key not in seen_sec:
                seen_sec.add(key)
                secrets.append(s)
        sm = f.get("sourcemap")
        if sm and sm.get("exposed"):
            sourcemaps.append({"js_url": f["url"], **sm})

    assets: list[dict[str, Any]] = []
    for f in files:
        if f.get("status") and f["status"] < 400:
            assets.append({"kind": "js", "value": f.get("final_url") or f["url"], "meta": {"status": f["status"], "length": f.get("length"), "secrets": len(f.get("secrets") or [])}})
    for e in endpoints[:80]:
        assets.append({"kind": "endpoint", "value": e, "meta": {"source": "js"}})
    if log:
        log(f"  js_analysis selesai: {len(files)} file, {len(endpoints)} endpoint unik, {len(secrets)} secret, {len(sourcemaps)} source map terekspos")
    return {
        "files": files, "endpoints": endpoints, "secrets": secrets, "sourcemaps": sourcemaps,
        "assets": assets, "budget_hit": budget_hit,
    }


def js_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    if report.get("secrets"):
        findings.extend(matches_to_findings(report["secrets"], target, module="webscan/js"))
    for sm in report.get("sourcemaps") or []:
        sources = sm.get("sources") or []
        findings.append(Finding(
            target=target, module="webscan/js",
            name="Source map (.map) terekspos untuk file JavaScript",
            severity="medium" if sm.get("has_sources_content") else "low",
            confidence="high",
            evidence=(
                f"JS: {sm.get('js_url')}\nSource map: {sm.get('url')}\nStatus: {sm.get('status')}\n"
                f"Jumlah source: {sm.get('sources_count')}\nMemuat sourcesContent: {sm.get('has_sources_content')}\n"
                f"Contoh source: {', '.join(sources[:12]) or '-'}"
            ),
            remediation=(
                "Nonaktifkan publikasi source map di produksi (hidden-source-map / hapus file .map dari server) "
                "atau batasi akses ke file .map; source map asli membuka source code frontend."
            ),
            cwe="CWE-540", cvss=5.3 if sm.get("has_sources_content") else 3.7,
            meta={"js_url": sm.get("js_url"), "map_url": sm.get("url"), "sources_count": sm.get("sources_count"), "sources_content": bool(sm.get("has_sources_content"))},
        ))
    return findings
