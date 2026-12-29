"""Subdomain takeover deep fingerprint (S3, GitHub Pages, Heroku, Azure, Shopify, dll)."""
from __future__ import annotations

import asyncio
from typing import Any, Callable

from ...core.findings import Finding
from ...core.http import HttpClient
from .dns import make_resolver, resolve_cnames

TAKEOVER_FINGERPRINTS: list[dict[str, Any]] = [
    {"provider": "AWS S3", "cname": ["s3.amazonaws.com", "s3-website", "s3.us-", "s3.eu-", "s3.ap-", "s3.sa-", "s3.ca-", "s3.amazonaws"], "body": ["NoSuchBucket", "The specified bucket does not exist", "Nosuchbucket"], "severity": "high"},
    {"provider": "GitHub Pages", "cname": ["github.io", "github.com"], "body": ["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/) you must provide an index.html file"], "severity": "high"},
    {"provider": "Heroku", "cname": ["herokuapp.com", "herokudns.com", "herokussl.com"], "body": ["No such app", "heroku | no such app"], "severity": "high"},
    {"provider": "Azure App Service", "cname": ["azurewebsites.net", "cloudapp.azure.com", "cloudapp.net", "trafficmanager.net", "azure-api.net", "azurefd.net"], "body": ["404 Web Site not found", "Error 404 - Web app not found", "Microsoft Azure Web App"], "severity": "high"},
    {"provider": "Shopify", "cname": ["myshopify.com"], "body": ["Sorry, this shop is currently unavailable"], "severity": "high"},
    {"provider": "Fastly", "cname": ["fastly.net", "fastlylb.net"], "body": ["Fastly error: unknown domain"], "severity": "high"},
    {"provider": "CloudFront", "cname": ["cloudfront.net"], "body": ["Bad request. ERROR: The request could not be satisfied"], "severity": "medium"},
    {"provider": "Surge.sh", "cname": ["surge.sh"], "body": ["project not found"], "severity": "high"},
    {"provider": "Cargo", "cname": ["cargocollective.com"], "body": ["404 &mdash; File not found", "If you're moving your domain away from Cargo"], "severity": "high"},
    {"provider": "Tumblr", "cname": ["tumblr.com"], "body": ["Whatever you were looking for doesn't currently exist at this address"], "severity": "high"},
    {"provider": "WordPress.com", "cname": ["wordpress.com"], "body": ["Do you want to register this domain"], "severity": "high"},
    {"provider": "Zendesk", "cname": ["zendesk.com"], "body": ["Help Center Closed"], "severity": "medium"},
    {"provider": "Ghost", "cname": ["ghost.io"], "body": ["The thing you were looking for is no longer here"], "severity": "high"},
    {"provider": "Fly.io", "cname": ["fly.dev"], "body": ["Could not find app"], "severity": "high"},
    {"provider": "Vercel", "cname": ["vercel.app", "now.sh", "vercel-dns.com"], "body": ["The deployment could not be found on Vercel", "DEPLOYMENT_NOT_FOUND"], "severity": "high"},
    {"provider": "Pantheon", "cname": ["pantheonsite.io"], "body": ["The gods are wise, but do not know of the site which you seek"], "severity": "high"},
    {"provider": "Readme.io", "cname": ["readme.io"], "body": ["The requested page could not be found"], "severity": "medium"},
    {"provider": "Unbounce", "cname": ["unbouncepages.com"], "body": ["The requested URL was not found on this server"], "severity": "medium"},
    {"provider": "Netlify", "cname": ["netlify.app", "netlify.com"], "body": ["Not Found - Request ID"], "severity": "medium"},
    {"provider": "DigitalOcean App Platform", "cname": ["ondigitalocean.app"], "body": ["could not be found"], "severity": "medium"},
]


def match_cname(cnames: list[str]) -> list[dict]:
    """Return kandidat fingerprint provider berdasarkan suffix CNAME."""
    hits: list[dict] = []
    for cname in cnames:
        c = cname.lower().rstrip(".")
        for fp in TAKEOVER_FINGERPRINTS:
            if any(suffix in c for suffix in fp["cname"]):
                if fp not in hits:
                    hits.append(fp)
    return hits


def body_fingerprint(body: str, provider: str | None = None) -> dict | None:
    """Cocokkan body respons dengan fingerprint takeover (opsional filter provider)."""
    text = (body or "")[:200_000]
    lowered = text.lower()
    for fp in TAKEOVER_FINGERPRINTS:
        if provider and fp["provider"] != provider:
            continue
        for needle in fp["body"]:
            if needle.lower() in lowered:
                return fp
    return None


async def check_takeover(subdomain: str, cnames: list[str], client: HttpClient,
                         log: Callable[[str], None] | None = None) -> tuple[Finding | None, dict | None]:
    """Periksa satu subdomain. Return (finding|None, asset_info|None)."""
    candidates = match_cname(cnames)
    if not candidates:
        return None, None
    body = ""
    http_status: int | None = None
    try:
        resp = await client.get(f"http://{subdomain}/", follow_redirects=True)
        http_status = resp.status_code
        body = resp.text[:200_000]
    except Exception as exc:
        if log:
            log(f"  takeover {subdomain}: fetch gagal ({exc})")
    matched_fp: dict | None = None
    for cand in candidates:
        matched_fp = body_fingerprint(body, cand["provider"])
        if matched_fp:
            break
    chosen = matched_fp or candidates[0]
    if log:
        log(f"  kandidat takeover {subdomain} → {chosen['provider']} (cname={', '.join(cnames)})")
    evidence = (
        f"Subdomain: {subdomain}\nCNAME: {', '.join(cnames)}\nProvider: {chosen['provider']}\n"
        f"HTTP status: {http_status}\nBody fingerprint cocok: {'ya' if matched_fp else 'tidak (perlu verifikasi manual)'}\n"
        f"Cuplikan body: {body[:400]!r}"
    )
    finding = Finding(
        target=subdomain,
        module="recon/takeover",
        name=f"Potensi Subdomain Takeover ({chosen['provider']})",
        severity=chosen["severity"] if matched_fp else "medium",
        confidence="high" if matched_fp else "medium",
        evidence=evidence,
        remediation=(
            "Hapus record DNS (CNAME/A) yang menggantung ke layanan pihak ketiga, atau klaim kembali "
            "resource/bucket/app pada provider tersebut. Audit rutin record DNS terhadap layanan yang sudah tidak dipakai."
        ),
        cwe="CWE-16",
        cvss=8.1 if matched_fp else 5.3,
        meta={"provider": chosen["provider"], "cname": cnames, "matched_body": bool(matched_fp)},
    )
    asset = {"kind": "subdomain", "value": subdomain, "meta": {"cname": cnames, "provider": chosen["provider"], "takeover_candidate": True}}
    return finding, asset


async def check_subdomains(subdomains: list[str], client: HttpClient, *, resolver: Any = None,
                           concurrency: int = 10, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Cek CNAME + fingerprint untuk daftar subdomain."""
    resolver = resolver or make_resolver(timeout=4.0)
    sem = asyncio.Semaphore(max(1, concurrency))
    findings: list[Finding] = []
    checked: list[dict] = []

    async def one(sub: str) -> None:
        async with sem:
            cnames = await resolve_cnames(sub, resolver)
            if not cnames:
                return
            finding, asset = await check_takeover(sub, cnames, client, log=log)
            checked.append({"subdomain": sub, "cnames": cnames, "candidate": bool(finding)})
            if finding:
                findings.append(finding)

    await asyncio.gather(*(one(s) for s in subdomains))
    return {"findings": findings, "checked": checked}
