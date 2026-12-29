"""Content discovery berbasis wordlist + ekstensi sesuai tech stack + soft-404 baseline."""
from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core import wordlist
from ...core.http import HttpClient, RequestBudgetExceeded
from ...core.tech import wordlist_files
from .crawler import extract_title, normalize_url

_TECH_EXTENSIONS: dict[str, list[str]] = {
    "php": ["php", "phps", "bak", "old", "swp", "inc", "txt", "zip", "tar.gz"],
    "laravel": ["php", "env", "bak", "log"],
    "wordpress": ["php", "bak", "old", "zip"],
    "node": ["js", "map", "json"],
    "nextjs": ["js", "json", "map"],
    "go": [],
    "python": ["py", "pyc", "bak", "txt"],
    "django": ["py", "bak", "json"],
    "flask": ["py", "bak"],
    "fastapi": ["py", "json"],
}
_PLACEHOLDERS = ("{{ext}}", "%EXT%", "{ext}", "FEXT")


def extensions_for(techs: list[dict[str, Any]] | None) -> list[str]:
    exts: list[str] = []
    for t in techs or []:
        for tag in t.get("tags") or []:
            for e in _TECH_EXTENSIONS.get(str(tag).lower(), []):
                if e not in exts:
                    exts.append(e)
    return exts


def build_paths(words: list[str], extensions: list[str] | None = None, *, allow_extensions: bool = True) -> list[str]:
    """Normalisasi wordlist → path unik; ekspansi placeholder {ext} dan ekstensi (maks 4 per kata)."""
    exts = extensions or []
    out: list[str] = []
    seen: set[str] = set()

    def add(p: str) -> None:
        if not p.startswith("/"):
            p = "/" + p
        if p not in seen:
            seen.add(p)
            out.append(p)

    for raw in words:
        w = str(raw or "").strip()
        if not w or w.startswith("#"):
            continue
        w = w.split()[0]
        if any(ph in w for ph in _PLACEHOLDERS):
            for ext in (exts or ["bak"]):
                p = w
                for ph in _PLACEHOLDERS:
                    p = p.replace(ph, ext)
                add(p)
            continue
        add(w)
        if allow_extensions and exts and "." not in w.rsplit("/", 1)[-1] and not w.endswith("/"):
            for ext in exts[:4]:
                add(f"{w}.{ext}")
    return out


def _body_text(resp, limit: int = 200_000) -> str:
    ctype = (resp.headers.get("content-type") or "").lower()
    if ctype and not any(t in ctype for t in ("html", "json", "xml", "text", "javascript")):
        return ""
    try:
        return resp.text[:limit]
    except Exception:
        return ""


def _fingerprint(status: int, body: bytes, title: str) -> tuple[int, int, str]:
    return status, len(body), hashlib.sha256(body[:200_000]).hexdigest()[:16]


async def _baseline(client: HttpClient, base: str, log: Callable[[str], None] | None, scope_target: str | None) -> dict[str, Any]:
    """Dua path acak untuk mendeteksi soft-404 (status 200 utk path tak ada)."""
    samples: list[dict[str, Any]] = []
    for _ in range(2):
        token = "gseye-" + secrets.token_hex(6)
        url = urljoin(base + "/", token)
        try:
            resp = await client.get(url, follow_redirects=False, scope_target=scope_target)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        _status, _len, _hash = _fingerprint(resp.status_code, resp.content, "")
        samples.append({"status": resp.status_code, "length": len(resp.content), "hash": _hash})
    soft = False
    if len(samples) == 2 and samples[0]["status"] == samples[1]["status"] and samples[0]["status"] not in (404, 410):
        a, b = samples[0], samples[1]
        if a["hash"] == b["hash"] or abs(a["length"] - b["length"]) <= max(32, int(max(a["length"], b["length"]) * 0.03)):
            soft = True
    base_info = {"samples": samples, "soft_404": soft}
    if log:
        log(f"  content discovery baseline: status={[s['status'] for s in samples]} soft_404={soft}")
    return base_info


def _is_soft_match(status: int, length: int, baseline: dict[str, Any]) -> bool:
    if not baseline.get("soft_404"):
        return False
    for s in baseline.get("samples") or []:
        if s["status"] == status:
            if length == s["length"]:
                return True
            tol = max(24, int(s["length"] * 0.02))
            if abs(length - s["length"]) <= tol:
                return True
    return False


async def discover_content(
    client: HttpClient,
    base_url: str,
    *,
    techs: list[dict[str, Any]] | None = None,
    wordlists: list[str] | None = None,
    extensions: list[str] | None = None,
    limit: int | None = 250,
    concurrency: int = 8,
    include_codes: tuple[int, ...] = (200, 201, 202, 203, 204, 206, 301, 302, 303, 307, 308, 401, 403, 405, 500),
    recurse_depth: int = 0,
    recurse_codes: tuple[int, ...] = (200, 301, 302, 401, 403),
    log: Callable[[str], None] | None = None,
    on_found: Callable[[dict[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Enumerasi path/file. Return {tested, found, baseline, assets, wordlists, extensions}."""
    base = normalize_url(base_url if "://" in base_url else "https://" + base_url)
    if not base:
        raise ValueError(f"URL tidak valid: {base_url}")
    parsed = urlparse(base)
    root = f"{parsed.scheme}://{parsed.netloc}"
    base_path = parsed.path.rstrip("/")
    files = wordlists or wordlist_files(techs or [])
    words = wordlist.load_many(files, limit=limit)
    exts = extensions if extensions is not None else extensions_for(techs)
    # placeholder extension expansion membutuhkan ekstensi; gunakan ekstensi stack atau 'bak'
    paths = build_paths(words, exts, allow_extensions=bool(exts))
    if log:
        log(f"  content discovery: {len(paths)} path dari wordlist {files} (ekstensi: {exts or '-'})")

    baseline = await _baseline(client, root + base_path, log, None)
    scope_target = base
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    found: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    tested = 0
    seen_urls: set[str] = set()
    seen_soft: set[tuple[int, int, str]] = set()
    budget_hit = False

    async def probe(path: str, parent: str = "") -> None:
        nonlocal tested, budget_hit
        url = urljoin(root + base_path + "/", path.lstrip("/")) if base_path else urljoin(root + "/", path.lstrip("/"))
        if url in seen_urls:
            return
        seen_urls.add(url)
        async with sem:
            if budget_hit:
                return
            try:
                resp = await client.get(url, follow_redirects=False, scope_target=scope_target)
            except RequestBudgetExceeded:
                budget_hit = True
                return
            except Exception:
                return
            tested += 1
        status = resp.status_code
        if status not in include_codes:
            return
        length = len(resp.content)
        if status in (404, 410):
            return
        _s, _l, digest = _fingerprint(status, resp.content, "")
        if _is_soft_match(status, length, baseline):
            return
        # respons 200 yang identik dengan path acak lain (soft 404 dinamis)
        if status == 200:
            key = (status, length, digest)
            if digest in {s["hash"] for s in baseline.get("samples") or []}:
                return
            seen_soft.add(key)
        body = _body_text(resp)
        title = extract_title(body)
        loc = resp.headers.get("location") or ""
        item = {
            "url": url, "path": (urlparse(url).path + ("?" + urlparse(url).query if urlparse(url).query else "")),
            "status": status, "length": length, "title": title,
            "content_type": (resp.headers.get("content-type") or "").split(";")[0].strip().lower(),
            "redirect": loc[:300] if status in (301, 302, 303, 307, 308) else "",
            "parent": parent,
        }
        found.append(item)
        assets.append({
            "kind": "http", "value": url,
            "meta": {
                "status": status, "length": length, "title": title, "hash": digest,
                "content_type": item["content_type"], "source": "content-discovery",
            },
        })
        if on_found:
            on_found(item)
        if log:
            log(f"  [{'2xx' if 200 <= status < 300 else status}] {item['path']} (len {length}, {item['content_type'] or '-'}{', → ' + loc[:80] if loc else ''})")

    for path in paths:
        if budget_hit:
            break
        await probe(path)
    # rekursi opsional ke direktori yang menarik
    if recurse_depth > 0 and found:
        dirs = []
        for f in found:
            if f["status"] in recurse_codes:
                p = urlparse(f["url"]).path
                if "." not in p.rsplit("/", 1)[-1]:
                    dirs.append(p.rstrip("/") + "/")
        dirs = list(dict.fromkeys(dirs))[: max(1, min(8, len(dirs)))]
        for d in dirs:
            sub_paths = [d.lstrip("/") + p.lstrip("/") for p in paths[: min(60, len(paths))]]
            for i, sp in enumerate(sub_paths):
                if budget_hit:
                    break
                await probe(sp, parent=d)

    if log:
        log(f"  content discovery selesai: {tested} request, {len(found)} path ditemukan")
    return {
        "base": root + base_path, "tested": tested, "found": found, "baseline": baseline,
        "assets": assets, "wordlists": files, "extensions": exts,
    }


def content_discovery_findings(report: dict[str, Any], target: str) -> list[Any]:
    """Temuan untuk path sensitif yang terdeteksi (backup/config/.git/env)."""
    from ...core.findings import Finding

    sensitive_rx = re.compile(
        r"(?i)(?:^|/)(?:\.git(?:/|$)|\.env(?:[./]|$)|\.svn(?:/|$)|\.hg(?:/|$)|web\.config(?:\.|$)|"
        r"wp-config\.php$|config\.(?:php|json|ya?ml|bak)$|composer\.(?:json|lock)$|"
        r"package(?:-lock)?\.json$|\.DS_Store$|id_rsa(?:\.|$)|phpinfo\.php$|server-status$|"
        r"actuator(?:/|$)|swagger(?:/|$)|openapi(?:/|$)|backup|dump|"
        r"[^/]*\.(?:sql|sql\.gz|zip|tar\.gz|bak|old|swp|map)$|[^/]*~$)"
    )
    findings: list[Finding] = []
    for f in report.get("found") or []:
        path = f.get("path") or urlparse(f.get("url", "")).path
        if f.get("status") in (200, 206) and sensitive_rx.search(path):
            findings.append(Finding(
                target=target, module="webscan/content-discovery",
                name=f"File/path sensitif dapat diakses: {path}",
                severity="high" if re.search(r"(?i)\.env|\.git|config|backup|dump|\.sql|id_rsa|composer\.lock", path) else "medium",
                confidence="high" if f.get("status") == 200 else "medium",
                evidence=(
                    f"URL: {f.get('url')}\nStatus: {f.get('status')}\nLength: {f.get('length')}\n"
                    f"Content-Type: {f.get('content_type')}\nTitle: {f.get('title') or '-'}"
                ),
                remediation=(
                    "Hapus/indungi file sensitif dari akses publik (blokir di web server/reverse proxy), "
                    "pindahkan konfigurasi ke luar document root, dan rotasi kredensial bila file memuat secret."
                ),
                cwe="CWE-538", cvss=7.5 if f.get("status") == 200 else 5.3,
                meta={"url": f.get("url"), "status": f.get("status"), "length": f.get("length")},
            ))
    return findings
