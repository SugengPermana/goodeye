"""Virtual host discovery: fuzzing header Host terhadap baseline acak."""
from __future__ import annotations

import asyncio
import hashlib
import re
import secrets
from typing import Any, Callable
from urllib.parse import urlparse

from ...core import wordlist
from ...core.http import HttpClient, RequestBudgetExceeded
from .crawler import extract_title, normalize_url


def _sig(resp) -> dict[str, Any]:
    content = resp.content or b""
    body = ""
    ctype = (resp.headers.get("content-type") or "").lower()
    if any(t in ctype for t in ("html", "json", "text", "xml")) or not ctype:
        try:
            body = resp.text[:50_000]
        except Exception:
            body = ""
    return {
        "status": resp.status_code,
        "length": len(content),
        "hash": hashlib.sha256(content[:200_000]).hexdigest()[:16],
        "title": extract_title(body),
        "location": (resp.headers.get("location") or "")[:200],
    }


def _different(base: dict[str, Any], cand: dict[str, Any]) -> bool:
    if base["status"] != cand["status"]:
        return True
    if base["hash"] != cand["hash"]:
        # toleransi hanya bila panjang sama dan status redirect sama? hash beda = konten beda
        return True
    return False


async def discover_vhosts(
    client: HttpClient,
    base_url: str,
    *,
    wordlist_name: str = "subdomains.txt",
    words: list[str] | None = None,
    limit: int = 200,
    concurrency: int = 8,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Coba Host: <kandidat>.<domain> pada URL target dan bandingkan dengan Host acak (baseline default server)."""
    base = normalize_url(base_url if "://" in base_url else "https://" + base_url)
    if not base:
        raise ValueError(f"URL tidak valid: {base_url}")
    parsed = urlparse(base)
    domain = (parsed.hostname or "").lower()
    if not domain or re.fullmatch(r"[\d.]+", domain):
        return {"base": base, "domain": domain, "tested": 0, "found": [], "baseline": {}, "assets": [], "note": "vhost discovery membutuhkan domain (bukan IP)"}
    # domain registrable sederhana: ambil 2 label terakhir (cukup untuk fuzzing)
    parts = domain.split(".")
    root_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain
    candidates = words if words is not None else wordlist.load_lines(wordlist_name, limit=limit)
    candidates = [str(w).strip().lower() for w in candidates if str(w).strip() and not str(w).startswith("#")]
    # buang kandidat yang sama dengan host asli / www
    candidates = [w for w in dict.fromkeys(candidates) if f"{w}.{root_domain}" != domain]
    if limit:
        candidates = candidates[: int(limit)]

    # baseline 1: host acak (default server); baseline 2: host asli
    random_host = f"gseye-{secrets.token_hex(5)}.{root_domain}"
    try:
        base_resp = await client.get(base, headers={"Host": random_host}, follow_redirects=False)
        baseline = _sig(base_resp)
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        return {"base": base, "domain": domain, "tested": 0, "found": [], "baseline": {}, "assets": [], "note": f"baseline gagal: {exc}"}
    baseline["random_host"] = random_host
    try:
        orig_resp = await client.get(base, headers={"Host": domain}, follow_redirects=False)
        baseline["original"] = _sig(orig_resp)
    except Exception:
        baseline["original"] = None
    if log:
        log(f"  vhost baseline (Host acak): HTTP {baseline['status']} len {baseline['length']} title '{baseline['title']}'")

    sem = asyncio.Semaphore(max(1, concurrency))
    found: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    tested = 0
    budget_hit = False

    async def probe(sub: str) -> None:
        nonlocal tested, budget_hit
        host = f"{sub}.{root_domain}"
        async with sem:
            if budget_hit:
                return
            try:
                resp = await client.get(base, headers={"Host": host}, follow_redirects=False)
            except RequestBudgetExceeded:
                budget_hit = True
                return
            except Exception:
                return
            tested += 1
        sig = _sig(resp)
        if not _different(baseline, sig):
            return
        # bila kandidat sama dengan perilaku host asli, biasanya bukan vhost terpisah
        orig = baseline.get("original")
        if orig and sig["hash"] == orig["hash"] and sig["status"] == orig["status"]:
            return
        item = {"host": host, "subdomain": sub, "url": base, **sig}
        found.append(item)
        assets.append({"kind": "vhost", "value": host, "meta": {"status": sig["status"], "length": sig["length"], "title": sig["title"], "source": "vhost"}})
        if log:
            log(f"  vhost ditemukan: {host} → HTTP {sig['status']}, len {sig['length']}, title '{sig['title']}'")

    await asyncio.gather(*(probe(sub) for sub in candidates))
    if budget_hit and log:
        log("  vhost: budget request tercapai, sebagian kandidat tidak diuji")
    if log:
        log(f"  vhost selesai: {tested} kandidat diuji, {len(found)} vhost berbeda dari baseline")
    return {
        "base": base, "domain": domain, "root_domain": root_domain,
        "tested": tested, "found": found, "baseline": baseline, "assets": assets,
    }


def vhost_findings(report: dict[str, Any], target: str) -> list[Any]:
    from ...core.findings import Finding

    findings: list[Finding] = []
    for item in report.get("found") or []:
        status = item.get("status")
        if status not in (200, 204, 301, 302, 303, 307, 308, 401, 403):
            continue
        findings.append(Finding(
            target=target, module="webscan/vhost",
            name=f"Virtual host terdeteksi: {item['host']} (HTTP {status})",
            severity="low" if status in (301, 302, 303, 307, 308) else "medium",
            confidence="high",
            evidence=(
                f"Host header: {item['host']}\nURL: {item.get('url')}\nStatus: {status}\n"
                f"Length: {item.get('length')}\nTitle: {item.get('title') or '-'}\nLocation: {item.get('location') or '-'}\n"
                f"Baseline Host acak: HTTP {(report.get('baseline') or {}).get('status')}"
            ),
            remediation=(
                "Pastikan vhost internal/admin tidak terekspos ke internet, terapkan autentikasi, "
                "dan set default vhost yang menolak Host tak dikenal."
            ),
            cwe="CWE-200", cvss=5.3 if status in (200, 204) else 3.7,
            meta={"host": item["host"], "status": status, "title": item.get("title") or ""},
        ))
    return findings
