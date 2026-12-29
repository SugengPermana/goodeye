"""Vulnerability checks pasif: security headers, cookie flags, CORS, TLS, file terekspos, directory listing."""
from __future__ import annotations

import hashlib
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from ..network.tls import inspect_tls_url, tls_findings

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy (mitigasi XSS)",
    "x-content-type-options": "X-Content-Type-Options: nosniff",
    "x-frame-options": "X-Frame-Options / frame-ancestors (anti-clickjacking)",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
CORS_PROBE_ORIGINS = ["https://goodseye-cors-probe.example", "null"]
LISTING_PATTERNS = [
    re.compile(r"(?i)<title>\s*Index of\s*/"),
    re.compile(r"(?i)<h1>\s*Index of\s*/"),
    re.compile(r"(?i)Directory listing for\s*/"),
    re.compile(r"(?i)\[To Parent Directory\]"),
    re.compile(r"(?i)>Parent Directory</a>"),
    re.compile(r"(?i)<title>\s*Directory listing"),
]
EXPOSED_FILE_CHECKS = [
    {
        "path": "/.git/HEAD", "label": "Git repository (.git/HEAD)", "severity": "high", "cwe": "CWE-538", "cvss": 7.5,
        "validate": lambda b, ct: bool(re.match(r"^(ref:\s|\[core\])", b.strip())) or bool(re.fullmatch(r"[0-9a-f]{40}", b.strip())),
    },
    {
        "path": "/.env", "label": "File environment (.env)", "severity": "high", "cwe": "CWE-538", "cvss": 8.2,
        "validate": lambda b, ct: "<html" not in b[:500].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)) and bool(re.search(r"(?i)(APP_KEY|DB_|DATABASE|SECRET|PASSWORD|TOKEN|API_KEY|AWS_|SMTP|MAIL_)", b)),
    },
    {
        "path": "/.svn/entries", "label": "Subversion metadata (.svn/entries)", "severity": "medium", "cwe": "CWE-538", "cvss": 5.3,
        "validate": lambda b, ct: bool(b.strip()) and "<html" not in b[:300].lower() and (re.match(r"^\d+", b.strip()) is not None or b.strip().startswith("dir")),
    },
    {
        "path": "/config.php.bak", "label": "Backup file config.php.bak", "severity": "high", "cwe": "CWE-538", "cvss": 7.5,
        "validate": lambda b, ct: "<?php" in b[:2000] or bool(re.search(r"(?i)(DB_PASSWORD|DB_USER|APP_KEY|password\s*=)", b)),
    },
]


def _header(resp, name: str) -> str:
    return resp.headers.get(name, "") or ""


def analyze_cookies(resp, is_https: bool) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        raw_list = resp.headers.get_list("set-cookie")
    except Exception:
        raw_list = [resp.headers.get("set-cookie", "")] if resp.headers.get("set-cookie") else []
    for raw in raw_list:
        raw = str(raw or "")
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        attrs: dict[str, Any] = {}
        for p in parts[1:]:
            if "=" in p:
                k, _, v = p.partition("=")
                attrs[k.strip().lower()] = v.strip()
            else:
                attrs[p.strip().lower()] = True
        samesite = attrs.get("samesite")
        out.append({
            "name": name,
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": str(samesite).capitalize() if isinstance(samesite, str) else None,
            "samesite_raw": samesite,
            "domain": attrs.get("domain"),
            "path": attrs.get("path"),
            "max_age": attrs.get("max-age"),
        })
    return out


def cookie_problems(cookie: dict[str, Any], is_https: bool) -> list[str]:
    problems: list[str] = []
    if not cookie.get("httponly"):
        problems.append("tanpa HttpOnly")
    if is_https and not cookie.get("secure"):
        problems.append("tanpa Secure (koneksi HTTPS)")
    ss = cookie.get("samesite")
    if ss is None:
        problems.append("tanpa SameSite")
    elif ss.lower() == "none" and not cookie.get("secure"):
        problems.append("SameSite=None tanpa Secure")
    return problems


def analyze_security_headers(resp, url: str) -> dict[str, Any]:
    headers = {k.lower(): v for k, v in resp.headers.items()}
    is_https = urlparse(url).scheme == "https"
    missing: list[str] = []
    for h in SECURITY_HEADERS:
        if not headers.get(h):
            missing.append(h)
    if is_https and not headers.get("strict-transport-security"):
        missing.append("strict-transport-security")
    if headers.get("x-frame-options") and headers.get("content-security-policy", "").find("frame-ancestors") >= 0:
        pass  # keduanya ada = lebih baik
    # validasi nilai umum
    weak: list[str] = []
    xcto = headers.get("x-content-type-options", "").lower().strip()
    if xcto and xcto != "nosniff":
        weak.append(f"X-Content-Type-Options tidak bernilai 'nosniff' ({xcto[:30]})")
    xfo = headers.get("x-frame-options", "").strip().upper()
    if xfo and xfo not in ("DENY", "SAMEORIGIN"):
        weak.append(f"X-Frame-Options tidak lazim ({xfo[:30]})")
    referrer = headers.get("referrer-policy", "").lower()
    if referrer in ("unsafe-url", "no-referrer-when-downgrade"):
        weak.append(f"Referrer-Policy lemah ({referrer})")
    hsts = headers.get("strict-transport-security", "")
    if hsts:
        m = re.search(r"max-age=(\d+)", hsts)
        if not m or int(m.group(1)) < 15552000:
            weak.append("HSTS max-age < 180 hari")
        if "includeSubDomains" not in hsts:
            weak.append("HSTS tanpa includeSubDomains")
    return {
        "url": url, "https": is_https, "present": {h: headers.get(h, "")[:300] for h in SECURITY_HEADERS if headers.get(h)},
        "missing": missing, "weak": weak,
        "server": headers.get("server", ""), "x_powered_by": headers.get("x-powered-by", ""),
        "leak_headers": {k: headers[k][:200] for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-debug-token", "x-runtime") if headers.get(k)},
    }


async def check_exposed_files(client: HttpClient, base_url: str, log: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for spec in EXPOSED_FILE_CHECKS:
        url = urljoin(base_url.rstrip("/") + "/", spec["path"].lstrip("/"))
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        ctype = (resp.headers.get("content-type") or "").lower()
        try:
            body = resp.text[:4000]
        except Exception:
            body = ""
        if not spec["validate"](body, ctype):
            continue
        entry = {
            "path": spec["path"], "url": url, "label": spec["label"], "severity": spec["severity"],
            "status": resp.status_code, "length": len(resp.content), "content_type": ctype.split(";")[0],
            "excerpt_hash": hashlib.sha256(resp.content[:4000]).hexdigest()[:16], "cwe": spec["cwe"], "cvss": spec["cvss"],
        }
        found.append(entry)
        if log:
            log(f"  file terekspos: {url} (HTTP 200, {len(resp.content)} B)")
    return found


def detect_directory_listing(body: str) -> bool:
    if not body:
        return False
    return any(rx.search(body[:60_000]) for rx in LISTING_PATTERNS)


async def check_cors(client: HttpClient, url: str, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    results: list[dict[str, Any]] = []
    for origin in CORS_PROBE_ORIGINS:
        try:
            resp = await client.get(url, headers={"Origin": origin}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception as exc:
            results.append({"origin": origin, "error": str(exc)[:160]})
            continue
        acao = _header(resp, "access-control-allow-origin").strip()
        acac = _header(resp, "access-control-allow-credentials").strip().lower()
        acam = _header(resp, "access-control-allow-methods").strip()
        credentials = acac == "true"
        reflected = bool(acao) and acao == origin
        wildcard = acao == "*"
        issue = ""
        severity = ""
        if reflected and credentials:
            issue, severity = "origin_reflected_with_credentials", "high"
        elif reflected:
            issue, severity = "origin_reflected", "medium"
        elif wildcard and credentials:
            issue, severity = "wildcard_with_credentials", "medium"
        results.append({
            "origin": origin, "status": resp.status_code, "acao": acao[:200], "acac": acac,
            "acam": acam[:200], "reflected": reflected, "wildcard": wildcard,
            "credentials": credentials, "issue": issue, "severity": severity,
        })
        if issue and log:
            log(f"  CORS misconfig ({issue}) pada {url} untuk Origin: {origin}")
    return {"url": url, "tests": results}


async def check_directory_listing(client: HttpClient, url: str, body: str | None = None, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    text = body
    if text is None:
        try:
            resp = await client.get(url, follow_redirects=True, retry_on_block=False)
            text = resp.text[:100_000] if resp.status_code == 200 else ""
        except RequestBudgetExceeded:
            raise
        except Exception:
            text = ""
    listed = detect_directory_listing(text or "")
    return {"url": url, "directory_listing": listed}


async def run_passive(
    client: HttpClient,
    base_url: str,
    *,
    check_tls: bool = True,
    check_files: bool = True,
    check_cors_enabled: bool = True,
    url: str | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Jalankan semua pemeriksaan pasif terhadap base_url. Return {findings, assets, details}."""
    url = url or base_url
    findings: list[Finding] = []
    assets: list[dict[str, Any]] = []
    details: dict[str, Any] = {"url": url}
    parse = urlparse(url)
    resp = None
    try:
        resp = await client.get(url, follow_redirects=True)
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        details["error"] = f"request gagal: {str(exc)[:200]}"
        log and log(f"  passive: gagal fetch {url}: {exc}")
        return {"findings": [], "assets": [], "details": details}
    final_url = str(resp.url)
    details["final_url"] = final_url
    details["status"] = resp.status_code
    is_https = urlparse(final_url).scheme == "https"
    body = ""
    ctype = (resp.headers.get("content-type") or "").lower()
    if "html" in ctype or not ctype:
        try:
            body = resp.text[:500_000]
        except Exception:
            body = ""
    assets.append({
        "kind": "http", "value": url,
        "meta": {"status": resp.status_code, "length": len(resp.content), "title": "", "hash": hashlib.sha256(resp.content[:200_000]).hexdigest()[:16], "content_type": ctype.split(";")[0].strip()},
    })

    # 1. security headers
    hdr = analyze_security_headers(resp, final_url)
    details["headers"] = hdr
    core_missing = [h for h in ("content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy") if h in hdr["missing"]]
    if core_missing:
        findings.append(Finding(
            target=url, module="vuln/passive/headers",
            name=f"Security headers belum lengkap ({len(hdr['missing'])} hilang)",
            severity="low", confidence="high",
            evidence=(
                f"URL: {final_url} (HTTP {resp.status_code})\nHeader hilang: {', '.join(hdr['missing'])}\n"
                f"Header ada: {', '.join(hdr['present'].keys()) or '-'}\nTemuan nilai lemah: {'; '.join(hdr['weak']) or '-'}"
            ),
            remediation=(
                "Tambahkan Content-Security-Policy yang ketat, X-Content-Type-Options: nosniff, "
                "X-Frame-Options: DENY/SAMEORIGIN (atau CSP frame-ancestors), Referrer-Policy, Permissions-Policy, "
                "dan Strict-Transport-Security (HTTPS, max-age >= 15552000; includeSubDomains)."
            ),
            cwe="CWE-693", cvss=3.7 if len(core_missing) >= 2 else 3.1,
            meta={"missing": hdr["missing"], "weak": hdr["weak"]},
        ))
    elif hdr["weak"]:
        findings.append(Finding(
            target=url, module="vuln/passive/headers",
            name="Konfigurasi security headers lemah",
            severity="low", confidence="high",
            evidence=f"URL: {final_url}\nTemuan: {'; '.join(hdr['weak'])}",
            remediation="Perbaiki nilai header keamanan sesuai rekomendasi OWASP Secure Headers.",
            cwe="CWE-693", cvss=3.1, meta={"weak": hdr["weak"]},
        ))
    if hdr["leak_headers"]:
        leak_text = ", ".join(f"{k}: {v[:60]}" for k, v in hdr["leak_headers"].items())
        version_like = re.search(r"\d+\.\d+", leak_text) or "x-powered-by" in hdr["leak_headers"] or "x-debug-token" in hdr["leak_headers"]
        findings.append(Finding(
            target=url, module="vuln/passive/headers",
            name="Header membocorkan informasi teknologi",
            severity="info" if not version_like else "low", confidence="high",
            evidence=f"URL: {final_url}\nHeader: {leak_text}",
            remediation="Matikan/anonimkan header Server dan X-Powered-By, serta header debug di produksi.",
            cwe="CWE-200", meta={"headers": hdr["leak_headers"]},
        ))

    # 2. cookie flags
    cookies = analyze_cookies(resp, is_https)
    details["cookies"] = cookies
    bad = []
    for c in cookies:
        probs = cookie_problems(c, is_https)
        if probs:
            bad.append({"cookie": c["name"], "problems": probs})
    if bad:
        findings.append(Finding(
            target=url, module="vuln/passive/cookies",
            name=f"Atribut keamanan cookie belum lengkap ({len(bad)} cookie)",
            severity="medium" if any("tanpa HttpOnly" in " ".join(b["problems"]) for b in bad) else "low",
            confidence="high",
            evidence="URL: " + final_url + "\n" + "\n".join(f"- {b['cookie']}: {', '.join(b['problems'])}" for b in bad),
            remediation="Set cookie sesi dengan HttpOnly; Secure; SameSite=Lax atau Strict; dan batasi atribut Domain/Path.",
            cwe="CWE-614" if any("Secure" in " ".join(b["problems"]) for b in bad) else "CWE-1004", cvss=4.3,
            meta={"cookies": bad},
        ))

    # 3. directory listing
    if resp.status_code == 200 and detect_directory_listing(body):
        details["directory_listing"] = True
        findings.append(Finding(
            target=url, module="vuln/passive/dir-listing", name="Directory listing aktif",
            severity="medium", confidence="high",
            evidence=f"URL: {final_url}\nBody memuat penanda index direktori (Index of / / Directory listing / Parent Directory).",
            remediation="Matikan autoindex (Apache: Options -Indexes; Nginx: autoindex off) dan tambahkan halaman index.",
            cwe="CWE-548", cvss=5.3, meta={"url": final_url},
        ))
    else:
        details["directory_listing"] = False

    # 4. CORS
    if check_cors_enabled:
        cors = await check_cors(client, final_url, log=log)
        details["cors"] = cors
        for t in cors.get("tests") or []:
            if t.get("issue"):
                findings.append(Finding(
                    target=url, module="vuln/passive/cors",
                    name="Kebijakan CORS terlalu permisif" + (" + credentials" if t.get("credentials") else ""),
                    severity=t.get("severity") or "medium", confidence="high",
                    evidence=(
                        f"URL: {final_url}\nOrigin dikirim: {t['origin']}\nHTTP {t['status']}\n"
                        f"Access-Control-Allow-Origin: {t.get('acao') or '-'}\n"
                        f"Access-Control-Allow-Credentials: {t.get('acac') or '-'}\n"
                        f"Access-Control-Allow-Methods: {t.get('acam') or '-'}\nPola: {t['issue']}"
                    ),
                    remediation=(
                        "Gunakan allowlist origin eksplisit (jangan merefleksikan header Origin), jangan kirim "
                        "Access-Control-Allow-Credentials: true untuk origin tak tepercaya, dan batasi method/header."
                    ),
                    cwe="CWE-942", cvss=7.5 if t.get("issue") == "origin_reflected_with_credentials" else 5.3,
                    meta={"origin": t["origin"], "issue": t["issue"]},
                ))
    else:
        details["cors"] = None

    # 5. exposed files
    if check_files:
        try:
            exposed = await check_exposed_files(client, final_url, log=log)
        except RequestBudgetExceeded:
            exposed = []
            details["budget_hit"] = True
        details["exposed_files"] = exposed
        for ex in exposed:
            findings.append(Finding(
                target=url, module="vuln/passive/exposed-files",
                name=f"File sensitif terekspos: {ex['label']}",
                severity=ex["severity"], confidence="high",
                evidence=f"URL: {ex['url']}\nStatus: HTTP {ex['status']}\nLength: {ex['length']}\nContent-Type: {ex['content_type'] or '-'}\nValidasi signature: cocok",
                remediation=(
                    "Hapus file dari document root atau blokir aksesnya di web server/reverse proxy, "
                    "pindahkan konfigurasi ke luar webroot, dan rotasi kredensial yang mungkin termuat di file tersebut."
                ),
                cwe=ex["cwe"], cvss=ex["cvss"], meta={"url": ex["url"], "path": ex["path"]},
            ))
            if ex["severity"] == "high":
                assets.append({"kind": "http", "value": ex["url"], "meta": {"status": ex["status"], "length": ex["length"], "title": ex["label"], "hash": ex["excerpt_hash"], "source": "passive"}})
    else:
        details["exposed_files"] = []

    # 6. TLS
    if check_tls and is_https:
        try:
            tls_info = await inspect_tls_url(final_url)
        except Exception as exc:
            tls_info = {"ok": False, "error": str(exc)[:160]}
        details["tls"] = {k: v for k, v in tls_info.items() if k not in ("der",)}
        if tls_info.get("ok"):
            findings.extend(tls_findings(tls_info, target=f"{urlparse(final_url).hostname}:{urlparse(final_url).port or 443}"))
            assets.append({"kind": "tls", "value": f"{(urlparse(final_url).hostname or '')}:{urlparse(final_url).port or 443}", "meta": {k: tls_info.get(k) for k in ("issuer", "subject", "not_after", "sha256", "protocol")}})
    else:
        details["tls"] = None

    if log:
        log(f"  passive selesai: {len(findings)} temuan ({sum(1 for f in findings if f.severity in ('high', 'critical'))} high/critical)")
    return {"findings": findings, "assets": assets, "details": details}
