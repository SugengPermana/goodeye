"""Pemeriksaan spesifik stack PHP: file sensitif/backup, phpinfo, Laravel, WordPress, LFI wrapper, deserialisasi, SSTI."""
from __future__ import annotations

import base64
import json
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from .active import _set_param

PHP_TAGS = {"php", "laravel", "wordpress", "codeigniter", "symfony", "composer"}

# path, label, severity, validator(body, content_type) -> bool, cwe
FILE_CHECKS: list[tuple[str, str, str, Any, str]] = [
    ("/.env", "File .env terekspos", "high",
     lambda b, ct: "<html" not in b[:400].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)) and bool(re.search(r"(?i)(APP_KEY|DB_|DATABASE|SECRET|PASSWORD|TOKEN|API_KEY|AWS_|SMTP|MAIL_|REDIS_)", b)), "CWE-538"),
    ("/.env.bak", "Backup .env.bak terekspos", "high",
     lambda b, ct: "<html" not in b[:400].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)) and bool(re.search(r"(?i)(APP_KEY|DB_|DATABASE|SECRET|PASSWORD|TOKEN|API_KEY)", b)), "CWE-538"),
    ("/.env.old", "Backup .env.old terekspos", "high",
     lambda b, ct: "<html" not in b[:400].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)) and bool(re.search(r"(?i)(APP_KEY|DB_|DATABASE|SECRET|PASSWORD|TOKEN|API_KEY)", b)), "CWE-538"),
    ("/.env.save", "Backup .env.save terekspos", "high",
     lambda b, ct: "<html" not in b[:400].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)) and bool(re.search(r"(?i)(APP_KEY|DB_|DATABASE|SECRET|PASSWORD|TOKEN|API_KEY)", b)), "CWE-538"),
    ("/.env~", "Backup .env~ terekspos", "high",
     lambda b, ct: "<html" not in b[:400].lower() and bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.+$", b)), "CWE-538"),
    ("/phpinfo.php", "phpinfo() terekspos", "medium",
     lambda b, ct: bool(re.search(r"(?i)(PHP Version\s*[\d.]+|phpinfo\(\)|PHP License|Configuration File \(php\.ini\))", b)), "CWE-200"),
    ("/info.php", "phpinfo() terekspos (info.php)", "medium",
     lambda b, ct: bool(re.search(r"(?i)(PHP Version\s*[\d.]+|phpinfo\(\)|PHP License|Configuration File \(php\.ini\))", b)), "CWE-200"),
    ("/test.php", "File test.php terekspos", "low",
     lambda b, ct: bool(re.search(r"(?i)(PHP Version\s*[\d.]+|phpinfo\(\))", b)), "CWE-200"),
    ("/index.php.bak", "Backup source index.php.bak", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(\$_(GET|POST|REQUEST|SERVER)|<\?php)", b[:5000])), "CWE-538"),
    ("/index.php.old", "Backup source index.php.old", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(\$_(GET|POST|REQUEST|SERVER)|<\?php)", b[:5000])), "CWE-538"),
    ("/index.php~", "Backup source index.php~", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(\$_(GET|POST|REQUEST|SERVER)|<\?php)", b[:5000])), "CWE-538"),
    ("/index.php.swp", "Swap file index.php.swp", "medium",
     lambda b, ct: "<?php" in b[:20000] or bool(re.search(r"(?i)(\$_(GET|POST|REQUEST|SERVER)|<\?php)", b[:20000])), "CWE-538"),
    ("/index.phps", "Source PHP terekspos (index.phps)", "high",
     lambda b, ct: ("<?php" in b[:5000] or bool(re.search(r"(?i)\$_(GET|POST|REQUEST|SERVER)", b[:5000]))) and ct.find("html") < 0, "CWE-538"),
    ("/config.php.bak", "Backup config.php.bak", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(DB_PASSWORD|DB_USER|APP_KEY|password\s*=)", b[:5000])), "CWE-538"),
    ("/config.php.old", "Backup config.php.old", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(DB_PASSWORD|DB_USER|APP_KEY|password\s*=)", b[:5000])), "CWE-538"),
    ("/config.php~", "Backup config.php~", "high",
     lambda b, ct: "<?php" in b[:5000] or bool(re.search(r"(?i)(DB_PASSWORD|DB_USER|APP_KEY|password\s*=)", b[:5000])), "CWE-538"),
    ("/config.php.swp", "Swap file config.php.swp", "high",
     lambda b, ct: "<?php" in b[:20000] or bool(re.search(r"(?i)(DB_PASSWORD|DB_USER|APP_KEY|password\s*=)", b[:20000])), "CWE-538"),
    ("/wp-config.php.bak", "Backup wp-config.php.bak", "high",
     lambda b, ct: "<?php" in b[:5000] or "DB_PASSWORD" in b[:5000] or "table_prefix" in b[:5000], "CWE-538"),
    ("/wp-config.php~", "Backup wp-config.php~", "high",
     lambda b, ct: "<?php" in b[:5000] or "DB_PASSWORD" in b[:5000], "CWE-538"),
    ("/composer.json", "composer.json terekspos", "low",
     lambda b, ct: _is_composer_json(b), "CWE-200"),
    ("/composer.lock", "composer.lock terekspos (dependensi & versi)", "low",
     lambda b, ct: _is_composer_lock(b), "CWE-200"),
    ("/storage/logs/laravel.log", "Log Laravel terekspos (storage/logs/laravel.log)", "high",
     lambda b, ct: bool(re.search(r"(?m)^\[\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}", b[:3000])) and bool(re.search(r"(?i)(ERROR|local\.ERROR|stack trace|Exception)", b[:3000])), "CWE-532"),
    ("/.env.example", "File .env.example terekspos", "low",
     lambda b, ct: bool(re.search(r"(?m)^[A-Z][A-Z0-9_]{2,}=.*$", b)) and "<html" not in b[:300].lower(), "CWE-200"),
    ("/readme.html", "readme.html WordPress (bocor versi)", "low",
     lambda b, ct: "wordpress" in b[:4000].lower() and bool(re.search(r"(?i)Version\s+[\d.]+", b[:4000])), "CWE-200"),
]

LARAVEL_CHECKS = [
    ("/_ignition/health-check", "Laravel Ignition health-check terekspos", "medium",
     lambda r: r.status_code == 200 and ("can_execute_requests" in r.text.lower() or "ignition" in r.text.lower()), "CWE-489"),
    ("/_ignition/execute-solution", "Laravel Ignition execute-solution endpoint terekspos", "high",
     lambda r: r.status_code in (200, 405, 500) and ("ignition" in r.text.lower() or r.status_code == 405), "CWE-749"),
    ("/telescope", "Laravel Telescope terekspos", "medium",
     lambda r: (r.status_code == 200 and "telescope" in r.text[:5000].lower()) or (r.status_code in (301, 302) and "telescope" in (r.headers.get("location") or "").lower()), "CWE-489"),
    ("/telescope/requests", "Laravel Telescope /requests terekspos", "high",
     lambda r: r.status_code == 200 and ("telescope" in r.text[:5000].lower() or "requests" in r.text[:5000].lower()) and "<html" in r.text[:2000].lower(), "CWE-489"),
    ("/_debugbar/open", "Laravel Debugbar terekspos", "medium",
     lambda r: r.status_code == 200 and bool(re.search(r"(?i)debugbar|phpdebugbar", r.text[:3000])), "CWE-489"),
]

SERIALIZED_RE = re.compile(r"(?:^|[;{&\"'\s])(?:O:\d+:\"[A-Za-z_\\][A-Za-z0-9_\\]*\":\d+:\{|a:\d+:\{[sib]:)")
SSTI_PARAMS = ["name", "q", "search", "page", "template", "view", "lang", "s"]
SSTI_PAYLOADS = [
    ("twig", "{{7*7}}", "49"),
    ("twig-mul", "{{7*'7'}}", "49"),
    ("smarty", "{math equation=\"7*7\"}", "49"),
]


def _is_composer_json(body: str) -> bool:
    try:
        data = json.loads(body)
    except (ValueError, TypeError):
        return False
    return isinstance(data, dict) and ("require" in data or "autoload" in data or "name" in data) and bool(re.search(r"(?i)composer|php|laravel|symfony", body[:1000]))


def _is_composer_lock(body: str) -> bool:
    try:
        data = json.loads(body[:2_000_000])
    except (ValueError, TypeError):
        return False
    return isinstance(data, dict) and isinstance(data.get("packages"), list) and ("content-hash" in data or "plugin-api-version" in data)


def _tags(techs: list[dict[str, Any]] | None) -> set[str]:
    out: set[str] = set()
    for t in techs or []:
        for tag in t.get("tags") or []:
            out.add(str(tag).lower())
    return out


def _add_result(ctx: dict[str, Any], **record: Any) -> None:
    ctx["results"].append(record)


def _asset(ctx: dict[str, Any], url: str, kind: str = "http", **meta: Any) -> None:
    ctx["assets"].append({"kind": kind, "value": url, "meta": {"source": "vuln/php", **meta}})


async def _get_file_check(client: HttpClient, base_url: str, path: str, label: str, severity: str, validator: Any, cwe: str, ctx: dict[str, Any], log) -> None:
    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
    try:
        resp = await client.get(url, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        return
    if resp.status_code != 200:
        return
    ctype = (resp.headers.get("content-type") or "").lower()
    try:
        body = resp.text[:20_000]
    except Exception:
        return
    try:
        if not validator(body, ctype):
            return
    except Exception:
        return
    record = {
        "kind": "php_file", "url": url, "path": path, "name": label, "severity": severity, "cwe": cwe,
        "cvss": {"high": 7.5, "medium": 5.3, "low": 3.1}.get(severity, 3.1),
        "evidence": f"URL: {url}\nStatus: HTTP {resp.status_code}\nLength: {len(resp.content)}\nContent-Type: {ctype.split(';')[0] or '-'}",
        "meta": {"url": url, "path": path},
    }
    ctx["results"].append(record)
    _asset(ctx, url, status=resp.status_code, length=len(resp.content), title=label, content_type=ctype.split(";")[0])
    if log:
        log(f"  PHP: {label} → {url}")


async def _check_laravel(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    for path, label, severity, test, cwe in LARAVEL_CHECKS:
        url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        try:
            matched = test(resp)
        except Exception:
            matched = False
        if not matched:
            continue
        record = {
            "kind": "laravel", "url": url, "path": path, "name": label, "severity": severity, "cwe": cwe,
            "cvss": {"high": 8.1, "medium": 5.3, "low": 3.1}.get(severity, 5.3),
            "evidence": f"URL: {url}\nStatus: HTTP {resp.status_code}\nLocation: {resp.headers.get('location') or '-'}\nLength: {len(resp.content)}",
            "meta": {"url": url, "path": path},
        }
        ctx["results"].append(record)
        _asset(ctx, url, status=resp.status_code, length=len(resp.content), title=label)
        if log:
            log(f"  PHP/Laravel: {label} → {url}")


async def _check_wordpress(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/") + "/"
    # user enumeration via ?author=1
    author_url = _set_param(root, "author", "1")
    try:
        resp = await client.get(author_url, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        resp = None
    if resp is not None:
        loc = resp.headers.get("location") or ""
        if resp.status_code in (301, 302, 303, 307, 308) and "/author/" in loc:
            record = {
                "kind": "wordpress", "url": author_url, "path": "/?author=1", "name": "WordPress user enumeration via ?author=1", "severity": "medium", "cwe": "CWE-200", "cvss": 5.3,
                "evidence": f"URL: {author_url}\nHTTP {resp.status_code} · Location: {loc[:250]}\nRedirect ke arsip penulis membocorkan slug username.",
                "meta": {"url": author_url, "location": loc[:250]},
            }
            ctx["results"].append(record)
            _asset(ctx, author_url, kind="endpoint", source="wordpress-author-enum", location=loc[:250])
            ctx["wp_users"] = True
            if log:
                log(f"  WordPress: user enumeration via ?author=1 → {loc[:100]}")
    # REST API users
    users_url = urljoin(root, "wp-json/wp/v2/users")
    try:
        uresp = await client.get(users_url, headers={"Accept": "application/json"}, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        uresp = None
    if uresp is not None and uresp.status_code == 200:
        try:
            data = uresp.json()
        except ValueError:
            data = None
        if isinstance(data, list) and data and isinstance(data[0], dict) and ("slug" in data[0] or "name" in data[0]):
            users = [{"id": u.get("id"), "name": u.get("name"), "slug": u.get("slug")} for u in data[:20] if isinstance(u, dict)]
            record = {
                "kind": "wordpress", "url": users_url, "path": "/wp-json/wp/v2/users", "name": "WordPress REST API membocorkan daftar user", "severity": "medium", "cwe": "CWE-200", "cvss": 5.3,
                "evidence": f"URL: {users_url}\nHTTP 200 · {len(users)} user terungkap: " + ", ".join(f"{u.get('slug') or u.get('name')}" for u in users[:10]),
                "meta": {"url": users_url, "users": users},
            }
            ctx["results"].append(record)
            _asset(ctx, users_url, kind="endpoint", source="wordpress-users", users=len(users))
            if log:
                log(f"  WordPress: REST API users terekspos ({len(users)} user)")
    # xmlrpc.php (POST system.listMethods — read-only)
    xmlrpc_url = urljoin(root, "xmlrpc.php")
    body = ('<?xml version="1.0"?><methodCall><methodName>system.listMethods</methodName>'
            '<params></params></methodCall>')
    try:
        xresp = await client.post(xmlrpc_url, content=body.encode("utf-8"), headers={"Content-Type": "text/xml"}, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        xresp = None
    if xresp is not None and xresp.status_code == 200 and "methodResponse" in xresp.text[:5000] and "system.listMethods" in xresp.text[:5000]:
        methods = re.findall(r"<string>([^<]{2,60})</string>", xresp.text[:20000])[:40]
        record = {
            "kind": "wordpress", "url": xmlrpc_url, "path": "/xmlrpc.php", "name": "WordPress XML-RPC aktif (system.listMethods)", "severity": "medium", "cwe": "CWE-200", "cvss": 5.3,
            "evidence": f"URL: {xmlrpc_url}\nHTTP 200 · XML-RPC merespons system.listMethods.\nMethod ({len(methods)}): {', '.join(methods[:20]) or '-'}",
            "meta": {"url": xmlrpc_url, "methods": methods[:20]},
        }
        ctx["results"].append(record)
        _asset(ctx, xmlrpc_url, kind="endpoint", source="wordpress-xmlrpc")
        if log:
            log(f"  WordPress: XML-RPC aktif di {xmlrpc_url} ({len(methods)} method)")
    # plugin/theme directory listing
    for sub in ("wp-content/plugins/", "wp-content/themes/", "wp-content/uploads/"):
        url = urljoin(root, sub)
        try:
            dresp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if dresp.status_code == 200 and ("<title>Index of" in dresp.text[:2000] or "Index of /" in dresp.text[:2000]):
            record = {
                "kind": "wordpress", "url": url, "path": "/" + sub, "name": f"Directory listing WordPress: {sub}", "severity": "low", "cwe": "CWE-548", "cvss": 3.7,
                "evidence": f"URL: {url}\nHTTP 200 · halaman index direktori terbuka.", "meta": {"url": url},
            }
            ctx["results"].append(record)
            if log:
                log(f"  WordPress: directory listing {url}")


async def _check_php_filter_lfi(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    """Probe wrapper php://filter pada parameter umum (hanya base URL, read-only)."""
    for param in ("file", "page", "view", "include", "template", "path"):
        url = _set_param(base_url, param, "php://filter/convert.base64-encode/resource=index.php")
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        text = resp.text[:200_000] if any(t in (resp.headers.get("content-type") or "").lower() for t in ("html", "text", "php", "")) or not resp.headers.get("content-type") else ""
        for m in re.finditer(r"[A-Za-z0-9+/]{40,}={0,2}", text):
            token = m.group(0)
            if len(token) % 4:
                token += "=" * (-len(token) % 4)
            try:
                decoded = base64.b64decode(token, validate=False)
            except Exception:
                continue
            if b"<?php" in decoded or b"root:x:0:0:" in decoded:
                record = {
                    "kind": "php_lfi", "url": url, "param": param, "name": f"LFI via php://filter pada parameter '{param}'", "severity": "high", "cwe": "CWE-22", "cvss": 7.5,
                    "evidence": f"URL: {url}\nParameter: {param}\nPayload: php://filter/convert.base64-encode/resource=index.php\nRespons memuat base64 yang terdekode menjadi source PHP ({len(decoded)} B).",
                    "meta": {"url": url, "param": param},
                }
                ctx["results"].append(record)
                if log:
                    log(f"  PHP: LFI php://filter terdeteksi pada parameter '{param}'")
                return


def _detect_serialized(resp, base_url: str, ctx: dict[str, Any], log) -> None:
    candidates: list[tuple[str, str]] = []
    try:
        for raw in resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []:
            val = str(raw).split(";", 1)[0]
            name, _, cookie_val = val.partition("=")
            candidates.append((f"cookie {name}", cookie_val))
        text = resp.text[:500_000] if "html" in (resp.headers.get("content-type") or "").lower() else ""
        for m in re.finditer(r"""(?:value|href|data-[a-z-]+)\s*=\s*["']([^"']{8,300})["']""", text):
            candidates.append(("markup value", m.group(1)))
    except Exception:
        return
    for where, value in candidates[:60]:
        if "O:" not in value and "a:" not in value:
            continue
        try:
            from urllib.parse import unquote
            decoded = unquote(value)
        except Exception:
            decoded = value
        if SERIALIZED_RE.search(decoded):
            record = {
                "kind": "php_deserialize", "url": base_url, "where": where, "name": "Indikasi data PHP terserialisasi pada input klien", "severity": "low", "cwe": "CWE-502", "cvss": 3.7,
                "evidence": f"URL: {base_url}\nLokasi: {where}\nNilai cocok pola serialisasi PHP (O:n:\"...\" / a:n:{...}) — kandidat insecure deserialization bila direfleksikan/diproses server.",
                "meta": {"url": base_url, "where": where},
            }
            ctx["results"].append(record)
            if log:
                log(f"  PHP: indikasi data terserialisasi pada {where}")
            return


async def _probe_ssti(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    for param in SSTI_PARAMS:
        probe_param = param if param in ("name", "q", "search", "page", "template", "view", "lang", "s") else param
        for engine, payload, expected in SSTI_PAYLOADS:
            url = _set_param(base_url, probe_param, payload)
            try:
                resp = await client.get(url, follow_redirects=False, retry_on_block=False)
            except RequestBudgetExceeded:
                raise
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            ctype = (resp.headers.get("content-type") or "").lower()
            if "html" not in ctype and "text" not in ctype and ctype:
                continue
            text = resp.text[:200_000]
            if expected in text and payload not in text and ("{{" not in text or "7*7" not in text):
                # hindari false positive halaman yang memang memuat angka 49: bandingkan baseline
                try:
                    base_resp = await client.get(base_url, follow_redirects=False, retry_on_block=False)
                    base_has = expected in (base_resp.text[:200_000] if base_resp.status_code == 200 else "")
                except Exception:
                    base_has = False
                if base_has:
                    continue
                record = {
                    "kind": "php_ssti", "url": url, "param": probe_param, "engine": engine, "name": f"Potensi SSTI {engine} pada parameter '{probe_param}'", "severity": "high", "cwe": "CWE-94", "cvss": 8.1,
                    "evidence": f"URL: {url}\nParameter: {probe_param}\nPayload: {payload}\nEvaluasi aritmetika menghasilkan '{expected}' (payload tidak lagi tampil mentah).",
                    "meta": {"url": url, "param": probe_param, "engine": engine},
                }
                ctx["results"].append(record)
                if log:
                    log(f"  PHP: potensi SSTI {engine} pada parameter '{probe_param}'")
                return


async def run_php(
    client: HttpClient,
    base_url: str,
    *,
    techs: list[dict[str, Any]] | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Pemeriksaan spesifik PHP. Return ``{findings, assets, details}``."""
    tags = _tags(techs)
    ctx: dict[str, Any] = {"results": [], "assets": []}
    if techs and not (tags & PHP_TAGS):
        if log:
            log(f"  php checks dilewati (stack terdeteksi: {', '.join(sorted(tags)) or '-'})")
        return {"findings": [], "assets": [], "details": {"skipped": True, "reason": "stack bukan PHP", "results": []}}
    budget_hit = False
    for path, label, severity, validator, cwe in FILE_CHECKS:
        if budget_hit:
            break
        try:
            await _get_file_check(client, base_url, path, label, severity, validator, cwe, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
    for fn in (_check_laravel, _check_wordpress, _check_php_filter_lfi, _probe_ssti):
        if budget_hit:
            break
        try:
            await fn(client, base_url, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"  php check {fn.__name__} gagal: {str(exc)[:120]}")
    if not budget_hit:
        try:
            resp = await client.get(base_url, follow_redirects=True, retry_on_block=False)
            _detect_serialized(resp, base_url, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception:
            pass
    report = {"findings": [], "assets": ctx["assets"], "details": {**ctx, "budget_hit": budget_hit, "skipped": False}}
    report["findings"] = php_findings(report, base_url)
    if log:
        log(f"  php checks selesai: {len(report['findings'])} temuan" + (" (budget request tercapai)" if budget_hit else ""))
    return report


_REMEDIATION = {
    "php_file": "Hapus file backup/source/konfigurasi dari document root atau blokir aksesnya; rotasi kredensial yang terekspos.",
    "laravel": "Nonaktifkan Ignition/Telescope/Debugbar di produksi (APP_DEBUG=false), batasi akses ke halaman debug, dan update framework.",
    "wordpress": "Batasi enumerasi user (REST API/author archive), nonaktifkan XML-RPC bila tak dipakai, matikan directory listing, dan update plugin/tema.",
    "php_lfi": "Jangan teruskan nama file dari input user ke include/require; gunakan allowlist dan matikan pembungkusan stream berbahaya.",
    "php_deserialize": "Jangan unserialize data dari input klien; gunakan JSON dan validasi tanda tangan/kelas yang diizinkan.",
    "php_ssti": "Jangan render template dari input user; gunakan template statis dan konteks sandbox.",
}


def php_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for rec in (report.get("details") or report).get("results") or []:
        findings.append(Finding(
            target=target, module=f"vuln/php/{rec.get('kind', 'check')}",
            name=rec.get("name") or "Temuan PHP", severity=rec.get("severity") or "info",
            confidence="high" if rec.get("kind") in ("php_file", "php_lfi", "laravel") else "medium",
            evidence=rec.get("evidence") or "", remediation=_REMEDIATION.get(rec.get("kind", ""), "Terapkan hardening sesuai praktik terbaik."),
            cwe=rec.get("cwe") or "CWE-200", cvss=rec.get("cvss"), meta=rec.get("meta") or {},
        ))
    return findings
