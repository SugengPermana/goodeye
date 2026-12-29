"""Phone / Username / IP intelligence + document metadata & dork generator.

Semua adapter API eksternal degradasi anggun bila key belum ada.
"""
from __future__ import annotations

import asyncio
import base64
import io
import ipaddress
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote_plus

from ...core.findings import Finding
from ...core.http import HttpClient
from ...core.settings import integration

SITES_FILE = Path(__file__).resolve().parent / "sites.json"


def load_sites() -> list[dict[str, Any]]:
    try:
        return json.loads(SITES_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []


def valid_username(username: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._\-]{1,64}", username or "")) and ".." not in username


def valid_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return None


# --------------------------------------------------------------------------
# IP intelligence
# --------------------------------------------------------------------------
async def _safe_get_json(client: HttpClient, url: str, *, params: dict | None = None, headers: dict | None = None,
                         method: str = "GET", auth: tuple[str, str] | None = None, json_body: Any = None,
                         timeout: float = 12.0) -> tuple[Any, str | None]:
    try:
        req_headers = dict(headers or {})
        if auth is not None:
            raw = f"{auth[0]}:{auth[1]}".encode("utf-8")
            req_headers.setdefault("Authorization", "Basic " + base64.b64encode(raw).decode("ascii"))
        resp = await client.request(
            method, url, params=params, headers=req_headers or None, json=json_body,
            allow_out_of_scope=True, timeout=timeout,
        )
    except Exception as exc:
        return None, f"request gagal: {exc}"
    if resp.status_code == 404:
        return None, "tidak ada data (404)"
    if resp.status_code == 401:
        return None, "API key tidak valid (401)"
    if resp.status_code == 429:
        return None, "rate limit / kuota habis (429)"
    if resp.status_code >= 400:
        return None, f"HTTP {resp.status_code}"
    try:
        return resp.json(), None
    except ValueError:
        return None, "respons bukan JSON"


async def shodan_internetdb(client: HttpClient, ip: str) -> dict[str, Any]:
    """Shodan InternetDB — gratis tanpa API key. https://internetdb.shodan.io/{ip}"""
    data, err = await _safe_get_json(client, f"https://internetdb.shodan.io/{ip}")
    if err and "404" in err:
        return {"source": "shodan_internetdb", "available": True, "note": "tidak ada data InternetDB untuk IP ini", "ports": [], "hostnames": [], "tags": [], "cpes": [], "vulns": []}
    if err or not isinstance(data, dict):
        return {"source": "shodan_internetdb", "available": False, "error": err or "data kosong", "ports": [], "hostnames": [], "tags": [], "cpes": [], "vulns": []}
    return {
        "source": "shodan_internetdb", "available": True,
        "ports": sorted(data.get("ports") or []),
        "hostnames": data.get("hostnames") or [],
        "tags": data.get("tags") or [],
        "cpes": data.get("cpes") or [],
        "vulns": data.get("vulns") or [],
        "domains": data.get("domains") or [],
    }


async def shodan_api(client: HttpClient, ip: str, key: str) -> dict[str, Any]:
    data, err = await _safe_get_json(client, f"https://api.shodan.io/shodan/host/{ip}", params={"key": key, "minify": "true"})
    if err or not isinstance(data, dict):
        return {"source": "shodan_api", "available": False, "error": err}
    return {
        "source": "shodan_api", "available": True,
        "org": data.get("org"), "isp": data.get("isp"), "asn": data.get("asn"), "os": data.get("os"),
        "country": data.get("country_name"), "city": data.get("city"), "hostnames": data.get("hostnames") or [],
        "domains": data.get("domains") or [], "tags": data.get("tags") or [],
        "ports": sorted([s.get("port") for s in data.get("data") or [] if isinstance(s, dict) and s.get("port")]),
        "vulns": list((data.get("vulns") or {}).keys()) if isinstance(data.get("vulns"), dict) else (data.get("vulns") or []),
        "services": [
            {"port": s.get("port"), "product": s.get("product"), "version": s.get("version"), "module": s.get("_shodan", {}).get("module") if isinstance(s.get("_shodan"), dict) else None}
            for s in (data.get("data") or [])[:40] if isinstance(s, dict)
        ],
    }


async def censys_api(client: HttpClient, ip: str, api_id: str, api_secret: str) -> dict[str, Any]:
    data, err = await _safe_get_json(client, f"https://search.censys.io/api/v2/hosts/{ip}", auth=(api_id, api_secret))
    if err or not isinstance(data, dict):
        return {"source": "censys", "available": False, "error": err}
    res = data.get("result") or {}
    services = [{"port": s.get("port"), "service_name": s.get("service_name"), "transport": s.get("transport_protocol")} for s in (res.get("services") or []) if isinstance(s, dict)]
    return {
        "source": "censys", "available": True, "services": services, "ports": sorted([s["port"] for s in services if s.get("port")]),
        "asn": (res.get("autonomous_system") or {}).get("asn"), "as_name": (res.get("autonomous_system") or {}).get("name"),
        "country": res.get("location", {}).get("country"), "labels": res.get("labels") or [],
    }


async def virustotal_api(client: HttpClient, ip: str, key: str) -> dict[str, Any]:
    data, err = await _safe_get_json(client, f"https://www.virustotal.com/api/v3/ip_addresses/{ip}", headers={"x-apikey": key})
    if err or not isinstance(data, dict):
        return {"source": "virustotal", "available": False, "error": err}
    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "source": "virustotal", "available": True, "asn": attrs.get("asn"), "as_owner": attrs.get("as_owner"),
        "country": attrs.get("country"), "reputation": attrs.get("reputation"),
        "analysis_stats": stats, "malicious": int(stats.get("malicious") or 0),
        "hostnames": (attrs.get("last_dns_records") or [])[:20] if isinstance(attrs.get("last_dns_records"), list) else [],
    }


async def abuseipdb_api(client: HttpClient, ip: str, key: str) -> dict[str, Any]:
    data, err = await _safe_get_json(
        client, "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": "90"}, headers={"Key": key, "Accept": "application/json"},
    )
    if err or not isinstance(data, dict):
        return {"source": "abuseipdb", "available": False, "error": err}
    d = data.get("data") or {}
    return {
        "source": "abuseipdb", "available": True, "abuse_confidence_score": d.get("abuseConfidenceScore"),
        "total_reports": d.get("totalReports"), "usage_type": d.get("usageType"), "isp": d.get("isp"),
        "domain": d.get("domain"), "country": d.get("countryCode"), "is_tor": d.get("isTor"),
    }


async def greynoise_api(client: HttpClient, ip: str, key: str) -> dict[str, Any]:
    data, err = await _safe_get_json(client, f"https://api.greynoise.io/v3/community/{ip}", headers={"key": key})
    if err or not isinstance(data, dict):
        return {"source": "greynoise", "available": False, "error": err}
    return {"source": "greynoise", "available": True, "noise": data.get("noise"), "riot": data.get("riot"), "classification": data.get("classification"), "name": data.get("name"), "last_seen": data.get("last_seen"), "link": data.get("link")}


async def ipinfo_api(client: HttpClient, ip: str, token: str = "") -> dict[str, Any]:
    params = {"token": token} if token else None
    data, err = await _safe_get_json(client, f"https://ipinfo.io/{ip}/json", params=params)
    if err or not isinstance(data, dict):
        return {"source": "ipinfo", "available": False, "error": err}
    loc = str(data.get("loc") or "")
    lat, _, lon = loc.partition(",")
    return {
        "source": "ipinfo", "available": True, "ip": data.get("ip"), "hostname": data.get("hostname"), "city": data.get("city"),
        "region": data.get("region"), "country": data.get("country"), "org": data.get("org"), "timezone": data.get("timezone"),
        "postal": data.get("postal"), "lat": lat or None, "lon": lon or None,
    }


async def ip_api_free(client: HttpClient, ip: str) -> dict[str, Any]:
    data, err = await _safe_get_json(client, f"http://ip-api.com/json/{ip}", params={"fields": "status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"})
    if err or not isinstance(data, dict) or data.get("status") != "success":
        return {"source": "ip-api", "available": False, "error": err or (data or {}).get("message", "gagal")}
    return {
        "source": "ip-api", "available": True, "ip": data.get("query"), "country": data.get("country"), "country_code": data.get("countryCode"),
        "region": data.get("regionName"), "city": data.get("city"), "lat": data.get("lat"), "lon": data.get("lon"),
        "timezone": data.get("timezone"), "isp": data.get("isp"), "org": data.get("org"), "as": data.get("as"), "asname": data.get("asname"),
        "reverse": data.get("reverse"), "mobile": data.get("mobile"), "proxy": data.get("proxy"), "hosting": data.get("hosting"),
    }


def _parse_asn(org: str | None) -> dict[str, str]:
    m = re.match(r"^(AS\d+)\s+(.+)$", (org or "").strip())
    return {"asn": m.group(1), "as_name": m.group(2)} if m else {}


async def run_ip_intel(client: HttpClient, ip: str, *, deep: bool = False, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Kumpulkan intel IP dari sumber gratis + adapter ber-key (bila tersedia di Settings)."""
    addr = valid_ip(ip)
    if not addr:
        raise ValueError(f"IP tidak valid: {ip}")
    result: dict[str, Any] = {"ip": addr, "sources": {}, "open_ports": [], "hostnames": [], "vulns": [], "tags": [], "asn": "", "org": "", "geo": {}}
    tasks: dict[str, Any] = {
        "shodan_internetdb": shodan_internetdb(client, addr),
        "ip_api": ip_api_free(client, addr),
        "ipinfo": ipinfo_api(client, addr, integration("ipinfo_token")),
    }
    keys = {k: integration(k) for k in ("shodan_api_key", "censys_api_id", "censys_api_secret", "virustotal_api_key", "abuseipdb_api_key", "greynoise_api_key")}
    if keys["shodan_api_key"]:
        tasks["shodan_api"] = shodan_api(client, addr, keys["shodan_api_key"])
    if deep:
        if keys["censys_api_id"] and keys["censys_api_secret"]:
            tasks["censys"] = censys_api(client, addr, keys["censys_api_id"], keys["censys_api_secret"])
        if keys["virustotal_api_key"]:
            tasks["virustotal"] = virustotal_api(client, addr, keys["virustotal_api_key"])
        if keys["abuseipdb_api_key"]:
            tasks["abuseipdb"] = abuseipdb_api(client, addr, keys["abuseipdb_api_key"])
        if keys["greynoise_api_key"]:
            tasks["greynoise"] = greynoise_api(client, addr, keys["greynoise_api_key"])
    names = list(tasks.keys())
    values = await asyncio.gather(*(tasks[n] for n in names), return_exceptions=True)
    ports: set[int] = set()
    for name, val in zip(names, values):
        if isinstance(val, Exception):
            val = {"source": name, "available": False, "error": str(val)}
        result["sources"][name] = val
        if not isinstance(val, dict):
            continue
        if val.get("available"):
            for p in val.get("ports") or val.get("open_ports") or []:
                if isinstance(p, int):
                    ports.add(p)
            for h in val.get("hostnames") or []:
                if isinstance(h, str) and h not in result["hostnames"]:
                    result["hostnames"].append(h)
            for v in val.get("vulns") or []:
                if isinstance(v, str) and v not in result["vulns"]:
                    result["vulns"].append(v)
            for t in val.get("tags") or []:
                if isinstance(t, str) and t not in result["tags"]:
                    result["tags"].append(t)
            if not result["asn"]:
                if val.get("asn"):
                    result["asn"] = str(val["asn"])
                elif val.get("org"):
                    parsed = _parse_asn(val["org"])
                    if parsed:
                        result["asn"] = parsed["asn"]
                        result.setdefault("as_name", parsed["as_name"])
                        result["org"] = result["org"] or val["org"]
            if not result["geo"]:
                geo = {k: val.get(k) for k in ("country", "city", "region", "lat", "lon", "timezone", "isp", "org") if val.get(k) is not None}
                if geo:
                    result["geo"] = geo
            if val.get("source") == "ipinfo" and val.get("org") and not result["org"]:
                result["org"] = val["org"]
    result["open_ports"] = sorted(ports)
    if log:
        result["summary"] = _ip_summary(result)
        log("  " + result["summary"])
    return result


def _ip_summary(result: dict[str, Any]) -> str:
    geo = result.get("geo") or {}
    parts = [result.get("ip", "")]
    if geo.get("city") or geo.get("country"):
        parts.append(f"{geo.get('city') or ''} {geo.get('country') or ''}".strip())
    if result.get("asn"):
        parts.append(result["asn"] + (f" {result.get('as_name') or ''}" if result.get("as_name") else ""))
    if result.get("open_ports"):
        parts.append("port terbuka: " + ", ".join(str(p) for p in result["open_ports"][:30]))
    if result.get("vulns"):
        parts.append("CVE: " + ", ".join(result["vulns"][:15]))
    return " | ".join(parts)


def ip_findings(report: dict[str, Any], target: str | None = None) -> list[Finding]:
    findings: list[Finding] = []
    ip = report.get("ip", "")
    tgt = target or ip
    if report.get("vulns"):
        findings.append(Finding(
            target=tgt, module="osint/intel/ip", name=f"CVE diketahui pada layanan IP {ip}",
            severity="high", confidence="medium",
            evidence=f"IP: {ip}\nVuln (Shodan InternetDB): {', '.join(report['vulns'][:40])}\nPort terbuka: {report.get('open_ports')}",
            remediation="Perbarui/patch layanan yang terekspos di port tersebut atau tutup akses dari internet (firewall/security group).",
            cwe="CWE-1104", cvss=7.5, meta={"ip": ip, "vulns": report["vulns"]},
        ))
    vt = (report.get("sources") or {}).get("virustotal") or {}
    abuse = (report.get("sources") or {}).get("abuseipdb") or {}
    if isinstance(vt, dict) and vt.get("available") and int(vt.get("malicious") or 0) > 0:
        findings.append(Finding(
            target=tgt, module="osint/intel/ip", name=f"IP dilaporkan berbahaya di VirusTotal ({vt.get('malicious')} engine)",
            severity="medium", confidence="medium",
            evidence=f"IP: {ip}\nAnalysis stats: {vt.get('analysis_stats')}\nReputation: {vt.get('reputation')}\nASN: {vt.get('asn')} {vt.get('as_owner')}",
            remediation="Verifikasi apakah IP ini milik organisasi atau pihak ketiga; jika milik sendiri, bersihkan host dan minta delisting.",
            cwe="CWE-200", meta={"ip": ip},
        ))
    if isinstance(abuse, dict) and abuse.get("available") and int(abuse.get("abuse_confidence_score") or 0) >= 50:
        findings.append(Finding(
            target=tgt, module="osint/intel/ip", name=f"IP dengan skor penyalahgunaan tinggi (AbuseIPDB {abuse.get('abuse_confidence_score')}%)",
            severity="medium", confidence="medium",
            evidence=f"IP: {ip}\nTotal laporan: {abuse.get('total_reports')}\nISP: {abuse.get('isp')}\nUsage type: {abuse.get('usage_type')}",
            remediation="Investigasi log akses; blokir/rate-limit bila IP eksternal yang berbahaya.", cwe="CWE-200", meta={"ip": ip},
        ))
    return findings


# --------------------------------------------------------------------------
# Phone intelligence
# --------------------------------------------------------------------------
PHONE_REGIONS = ["ID", "SG", "MY", "US", "GB", "AU", "IN", "JP", "NL", "DE"]


def parse_phone(number: str) -> dict[str, Any]:
    """Parse nomor telepon (libphonenumber via phonenumbers bila tersedia)."""
    raw = (number or "").strip()
    result: dict[str, Any] = {"input": raw, "valid": False, "possible": False, "formats": {}, "country": None, "region": None, "carrier": None, "timezone": [], "line_type": None, "note": ""}
    if not raw:
        result["error"] = "nomor kosong"
        return result
    try:
        import phonenumbers
        from phonenumbers import carrier, geocoder, timezone as ptz
    except Exception:
        result["note"] = "library phonenumbers tidak terpasang; hanya format dasar"
        digits = re.sub(r"\D", "", raw)
        result["formats"] = {"e164": "+" + digits if digits else "", "national": digits}
        result["possible"] = 8 <= len(digits) <= 15
        result["valid"] = result["possible"]
        return result
    parsed = None
    for region in [None] + PHONE_REGIONS:
        try:
            candidate = phonenumbers.parse(raw, region)
        except Exception:
            continue
        if phonenumbers.is_possible_number(candidate):
            parsed = candidate
            if phonenumbers.is_valid_number(candidate):
                break
    if parsed is None:
        result["error"] = "nomor tidak dapat diparse"
        return result
    result["valid"] = bool(phonenumbers.is_valid_number(parsed))
    result["possible"] = bool(phonenumbers.is_possible_number(parsed))
    result["country"] = phonenumbers.region_code_for_number(parsed)
    try:
        result["region"] = geocoder.description_for_number(parsed, "en") or None
    except Exception:
        pass
    result["formats"] = {
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
        "rfc3966": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966),
    }
    try:
        result["carrier"] = carrier.name_for_number(parsed, "en") or None
    except Exception:
        pass
    try:
        result["timezone"] = list(ptz.time_zones_for_number(parsed))
    except Exception:
        pass
    try:
        nt = phonenumbers.number_type(parsed)
        result["line_type"] = {
            phonenumbers.PhoneNumberType.MOBILE: "mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "fixed_line",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_or_mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "toll_free",
            phonenumbers.PhoneNumberType.VOIP: "voip",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "premium_rate",
            phonenumbers.PhoneNumberType.SHARED_COST: "shared_cost",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "personal_number",
            phonenumbers.PhoneNumberType.PAGER: "pager",
            phonenumbers.PhoneNumberType.UAN: "uan",
            phonenumbers.PhoneNumberType.VOICEMAIL: "voicemail",
        }.get(nt, "unknown")
    except Exception:
        pass
    return result


def run_phone_intel(number: str) -> dict[str, Any]:
    parsed = parse_phone(number)
    return {"phone": parsed}


def phone_findings(report: dict[str, Any], target: str | None = None) -> list[Finding]:
    p = report.get("phone") or {}
    if not p.get("valid"):
        return []
    return [Finding(
        target=target or p.get("input", ""), module="osint/intel/phone",
        name=f"Informasi nomor telepon: {p.get('formats', {}).get('e164', '')}",
        severity="info", confidence="high",
        evidence=(
            f"Input: {p.get('input')}\nE.164: {p['formats'].get('e164')}\nNegara: {p.get('country')} ({p.get('region') or '-'})\n"
            f"Operator: {p.get('carrier') or 'tidak diketahui'}\nTipe: {p.get('line_type')}\nTimezone: {', '.join(p.get('timezone') or [])}"
        ),
        remediation="Batasi penyebaran nomor pribadi; waspadai SIM swap & social engineering yang memanfaatkan nomor tersebut.",
        cwe="CWE-200", meta={"phone": p},
    )]


# --------------------------------------------------------------------------
# Username intelligence (Sherlock-style)
# --------------------------------------------------------------------------
async def check_username_on_site(client: HttpClient, site: dict[str, Any], username: str) -> dict[str, Any]:
    template_url = str(site.get("url") or "")
    if not template_url or site.get("check") == "disabled":
        return {"site": site.get("name"), "url": "", "found": None, "status": "skipped"}
    url = template_url.replace("{username}", username)
    if url.endswith("{username}") or quote_plus(username) not in url and username not in url:
        return {"site": site.get("name"), "url": url, "found": None, "status": "invalid-template"}
    try:
        resp = await client.get(url, follow_redirects=True, allow_out_of_scope=True, timeout=12.0)
    except Exception as exc:
        return {"site": site.get("name"), "url": url, "found": None, "status": f"error: {str(exc)[:80]}"}
    check = site.get("check", "status")
    not_found = site.get("not_found") or []
    found: bool | None = None
    if check == "status":
        found = resp.status_code not in [int(x) for x in not_found if str(x).isdigit()] and resp.status_code < 400
    elif check == "body":
        # t.me: ditemukan bila halaman menampilkan kontak (bukan halaman "not found")
        low = resp.text.lower()
        markers = [str(x).lower() for x in not_found]
        found = resp.status_code == 200 and not any(m in low for m in markers) or (resp.status_code == 200 and "tgme_page_title" in low)
        if resp.status_code >= 400:
            found = False
    elif check == "body_not":
        low = resp.text.lower()
        markers = [str(x).lower() for x in not_found]
        found = resp.status_code == 200 and not any(m in low for m in markers)
    return {
        "site": site.get("name"), "url": url, "found": found, "status_code": resp.status_code,
        "status": "found" if found else ("not-found" if found is False else "unknown"),
    }


async def run_username_intel(client: HttpClient, username: str, *, sites: list[str] | None = None,
                             concurrency: int = 10, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    username = (username or "").strip().lstrip("@")
    if not valid_username(username):
        raise ValueError("username tidak valid (huruf/angka/._- maks 64)")
    catalogue = load_sites()
    if sites:
        wanted = {s.lower() for s in sites}
        catalogue = [s for s in catalogue if str(s.get("name", "")).lower() in wanted]
    sem = asyncio.Semaphore(max(1, concurrency))

    async def one(site: dict[str, Any]) -> dict[str, Any]:
        async with sem:
            return await check_username_on_site(client, site, username)

    results = await asyncio.gather(*(one(s) for s in catalogue))
    found = [r for r in results if r.get("found")]
    errors = [r for r in results if str(r.get("status", "")).startswith("error")]
    if log:
        log(f"  username '{username}': {len(found)} profil ditemukan dari {len(results)} situs dicek ({len(errors)} error)")
    return {"username": username, "found": found, "results": results, "summary": {"checked": len(results), "found": len(found), "errors": len(errors)}}


def username_findings(report: dict[str, Any], target: str | None = None) -> list[Finding]:
    found = report.get("found") or []
    if not found:
        return []
    username = report.get("username", "")
    return [Finding(
        target=target or username, module="osint/intel/username",
        name=f"Profil publik ditemukan untuk username '{username}' ({len(found)} situs)",
        severity="info", confidence="medium",
        evidence="Username: " + username + "\n" + "\n".join(f"- {r['site']}: {r['url']}" for r in found[:40]),
        remediation="Tinjau profil publik yang tertaut ke identitas; pisahkan username untuk akun pribadi vs profesional bila perlu.",
        cwe="CWE-200", meta={"username": username, "profiles": [{k: r.get(k) for k in ("site", "url")} for r in found]},
    )]


# --------------------------------------------------------------------------
# Document metadata analyzer (PDF/DOCX/XLSX/JPEG) — offline
# --------------------------------------------------------------------------
_PDF_META = re.compile(rb"/(Author|Creator|Producer|Title|Subject|CreationDate|ModDate|Keywords)\s*\(([^)]{0,300})\)")
_PDF_XMP = re.compile(rb"<(dc:creator|dc:title|xmp:CreatorTool|pdf:Producer|CreateDate|ModifyDate|xmp:CreateDate|xmp:ModifyDate)>([^<]{0,300})<")
_JPEG_EXIF_ASCII = re.compile(rb"(?:Artist|Copyright|ImageDescription|Software|Make|Model)\x00?([\x20-\x7e]{4,120})")


def extract_document_metadata(data: bytes, filename: str = "") -> dict[str, Any]:
    """Ekstrak metadata dari PDF/DOCX/XLSX/PPTX/JPEG. Return dict {format, metadata{...}, warnings[]}."""
    meta: dict[str, Any] = {}
    warnings: list[str] = []
    fmt = Path(filename).suffix.lower().lstrip(".") if filename else ""
    if data[:5] == b"%PDF-":
        fmt = "pdf"
        for m in _PDF_META.finditer(data[:2_000_000]):
            meta[m.group(1).decode("latin-1")] = m.group(2).decode("latin-1", "replace").strip()
        for m in _PDF_XMP.finditer(data[:2_000_000]):
            key = m.group(1).decode("latin-1").split(":")[-1]
            val = m.group(2).decode("utf-8", "replace").strip()
            if val and key not in meta:
                meta[key] = val
        embedded = re.findall(rb"/EmbeddedFile|/JavaScript|/JS\b|/Launch\b|/OpenAction", data[:2_000_000])
        if embedded:
            warnings.append(f"PDF memuat penanda aktif/tertanam: {sorted({e.decode('latin-1') for e in embedded})}")
    elif data[:2] == b"PK" and data[2:4] in (b"\x03\x04", b"\x05\x06"):
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
            names = zf.namelist()
            if "word/document.xml" in names:
                fmt = "docx"
                core = "docProps/core.xml"
            elif "xl/workbook.xml" in names:
                fmt = "xlsx"
                core = "docProps/core.xml"
            elif "ppt/presentation.xml" in names:
                fmt = "pptx"
                core = "docProps/core.xml"
            else:
                core = ""
            if core in names:
                xml = zf.read(core).decode("utf-8", "replace")
                for tag, value in re.findall(r"<(?:dc:|cp:|dcterms:)?([A-Za-z]+)[^>]*>([^<]{1,300})</", xml):
                    if tag in ("creator", "lastModifiedBy", "title", "subject", "description", "keywords", "created", "modified", "revision", "category"):
                        meta[tag] = value.strip()
            if "docProps/app.xml" in names:
                xml = zf.read("docProps/app.xml").decode("utf-8", "replace")
                for tag, value in re.findall(r"<(Application|Company|Manager|Template|TotalTime|AppVersion)>([^<]{1,200})</", xml):
                    meta[tag] = value.strip()
        except Exception as exc:
            warnings.append(f"gagal membaca arsip office: {exc}")
    elif data[:3] == b"\xff\xd8\xff":
        fmt = "jpeg"
        segment = data[:256_000]
        for label in (b"Artist", b"Copyright", b"ImageDescription", b"Software", b"Make", b"Model"):
            idx = segment.find(label)
            if idx >= 0:
                raw = segment[idx + len(label): idx + len(label) + 160]
                text = bytes(b for b in raw if 32 <= b < 127).decode("ascii", "ignore").strip("\x00 ")
                if len(text) >= 3:
                    meta[label.decode()] = text[:160]
        if re.search(rb"<x:xmpmeta|<rdf:RDF", segment):
            for tag, value in re.findall(rb"<(dc:creator|dc:title|xmp:CreatorTool|photoshop:Credit|Iptc4xmpCore:Location)[^>]*>([^<]{1,200})<", segment):
                meta.setdefault(tag.decode("latin-1").split(":")[-1], value.decode("utf-8", "replace").strip())
    return {"format": fmt or "unknown", "metadata": meta, "warnings": warnings}


def metadata_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    meta = report.get("metadata") or {}
    authors = {k: v for k, v in meta.items() if k.lower() in ("author", "creator", "lastmodifiedby", "artist", "company", "manager", "copyright") and v}
    if authors:
        findings.append(Finding(
            target=target, module="osint/metadata", name="Metadata dokumen membocorkan informasi pembuat/internal",
            severity="low", confidence="high",
            evidence="File: " + str(report.get("file", "")) + "\n" + "\n".join(f"{k}: {v}" for k, v in meta.items() if v),
            remediation="Bersihkan metadata (exiftool -all= / office Document Inspector) sebelum file dipublikasikan.",
            cwe="CWE-200", meta={"metadata": meta},
        ))
    if report.get("warnings"):
        findings.append(Finding(
            target=target, module="osint/metadata", name="Dokumen memuat fitur aktif/tertanam yang perlu ditinjau",
            severity="medium", confidence="medium",
            evidence=f"File: {report.get('file', '')}\n" + "\n".join(report["warnings"]),
            remediation="Tinjau konten aktif (JavaScript/EmbeddedFile/OpenAction) dan sumber dokumen sebelum dibuka.", cwe="CWE-200",
        ))
    return findings


# --------------------------------------------------------------------------
# Google dork generator (menghasilkan query/link, bukan scraping)
# --------------------------------------------------------------------------
def dork_queries(target: str, *, target_type: str = "domain", limit: int = 20) -> list[dict[str, str]]:
    d = (target or "").strip().lower()
    if target_type == "domain":
        queries = [
            f"site:{d} ext:pdf OR ext:doc OR ext:xls",
            f"site:{d} ext:env OR ext:ini OR ext:conf OR ext:log",
            f"site:{d} ext:bak OR ext:old OR ext:sql OR ext:zip",
            f"site:{d} inurl:admin OR inurl:login OR inurl:dashboard",
            f"site:{d} intitle:\"index of\"",
            f"site:{d} inurl:api OR inurl:swagger OR inurl:openapi",
            f"site:{d} \"password\" OR \"api_key\" OR \"secret\"",
            f"site:{d} inurl:phpinfo.php OR inurl:.git",
            f"site:*{d} -site:www.{d}",
            f"site:{d} inurl:redirect OR inurl:url= OR inurl:next=",
            f"site:{d} ext:js inurl:config",
            f"site:{d} inurl:graphql",
            f"\"{d}\" \"@\" email",
            f"site:pastebin.com \"{d}\"",
            f"site:github.com \"{d}\" password OR token OR secret",
            f"site:trello.com \"{d}\"",
            f"site:docs.google.com \"{d}\"",
            f"site:{d} inurl:backup OR inurl:db OR inurl:dump",
            f"site:{d} inurl:v1 OR inurl:v2 inurl:api",
            f"site:{d} -inurl:https",
        ]
    elif target_type == "email":
        queries = [f"\"{d}\" site:pastebin.com", f"\"{d}\" site:github.com", f"\"{d}\" filetype:pdf OR filetype:xlsx", f"\"{d}\" site:trello.com", f"\"{d}\" site:docs.google.com"]
    elif target_type == "org":
        queries = [f"site:github.com \"{d}\"", f"site:{d} filetype:pdf", f"\"{d}\" employees site:linkedin.com", f"\"{d}\" site:crunchbase.com", f"\"{d}\" site:sec.gov"]
    else:
        queries = [f"\"{d}\" site:pastebin.com", f"\"{d}\" filetype:env OR filetype:sql OR filetype:log", f"\"{d}\" site:github.com"]
    out = []
    for q in queries[:limit]:
        out.append({"query": q, "url": f"https://www.google.com/search?q={quote_plus(q)}", "duckduckgo": f"https://duckduckgo.com/?q={quote_plus(q)}", "bing": f"https://www.bing.com/search?q={quote_plus(q)}"})
    return out
