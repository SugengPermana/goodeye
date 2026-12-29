"""Pemeriksaan spesifik stack Python (Django/Flask/FastAPI): debug page, admin, Werkzeug console, source leak, docs, Jinja2/Mako SSTI, traversal."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from .active import _set_param

PY_TAGS = {"python", "django", "flask", "fastapi", "starlette", "werkzeug", "jinja2", "uvicorn", "gunicorn"}

SOURCE_CHECKS = [
    ("/settings.py", "File settings.py terekspos", "high"),
    ("/config.py", "File config.py terekspos", "high"),
    ("/app.py", "File app.py terekspos", "high"),
    ("/local_settings.py", "File local_settings.py terekspos", "high"),
    ("/wsgi.py", "File wsgi.py terekspos", "medium"),
    ("/manage.py", "File manage.py terekspos", "medium"),
    ("/requirements.txt", "File requirements.txt terekspos", "low"),
]
DJANGO_DEBUG_RX = re.compile(
    r"(?i)(You[’']re seeing this error because you have\s*(?:<[^>]+>\s*)?DEBUG\s*=\s*True|DEBUG\s*=\s*True\s+in your Django settings|Using the URLconf defined in|Django tried these URL patterns|DisallowedHost at)"
)
WERKZEUG_RX = re.compile(r"(?i)(Werkzeug\s+Debugger|interactive debugger|__debugger__|Console\s*<[^>]*>.*Werkzeug)")
FASTAPI_DOCS = [
    ("/docs", "Swagger UI (FastAPI /docs) terekspos", "low"),
    ("/redoc", "ReDoc (FastAPI /redoc) terekspos", "low"),
    ("/openapi.json", "OpenAPI schema (/openapi.json) terekspos", "low"),
]
SSTI_PARAMS = ["name", "q", "search", "page", "template", "view", "id", "lang"]
PY_SSTI_PAYLOADS = [
    ("jinja2", "{{7*7}}", "49"),
    ("mako", "${7*7}", "49"),
    ("jinja2-str", "{{7*'7'}}", "7777777"),
]
TRAVERSAL_PATHS = [
    "/static/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/media/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/assets/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/static/..%2f..%2f..%2f..%2f..%2fwindows%2fwin.ini",
]
REMED = {
    "python_debug": "Set DEBUG=False di produksi, konfigurasikan ALLOWED_HOSTS, dan kirim error generik tanpa stack trace.",
    "python_admin": "Batasi akses panel admin ke jaringan internal/IP allowlist, aktifkan 2FA, dan ganti URL admin bila perlu.",
    "python_werkzeug": "Jalankan Flask tanpa debug/reloader di produksi (debug=False, use_debugger=False, use_reloader=False) dan pin PIN debugger.",
    "python_source": "Hapus file source konfigurasi dari document root, rotasi SECRET_KEY/kredensial yang terekspos, dan pastikan server hanya menyajikan direktori statis.",
    "python_fastapi": "Batasi akses /docs, /redoc, dan /openapi.json di produksi (docs_url=None/redoc_url=None/openapi_url=None atau di balik auth).",
    "python_ssti": "Jangan render template Jinja2/Mako dari input user; gunakan render_template dengan template statis dan autoescape.",
    "python_traversal": "Gunakan send_from_directory / StaticFiles yang aman dan tolak path traversal; jangan gabung path dari input user.",
}


def _tags(techs: list[dict[str, Any]] | None) -> set[str]:
    out: set[str] = set()
    for t in techs or []:
        out.add(str(t.get("name") or "").lower())
        for tag in t.get("tags") or []:
            out.add(str(tag).lower())
    return out


def _asset(ctx: dict[str, Any], url: str, kind: str = "endpoint", **meta: Any) -> None:
    ctx["assets"].append({"kind": kind, "value": url, "meta": {"source": "vuln/python", **meta}})


def _record(ctx: dict[str, Any], **rec: Any) -> None:
    ctx["results"].append(rec)


async def _check_debug_page(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    probe_url = root + "/goodseye-nonexistent-" + "d1e2f3" + "/"
    for url in (probe_url, _set_param(base_url, "debug", "1")):
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        text = resp.text[:200_000] if resp.status_code >= 400 or "html" in (resp.headers.get("content-type") or "").lower() else ""
        if not text:
            continue
        m = DJANGO_DEBUG_RX.search(text)
        if not m:
            continue
        _record(ctx, {
            "kind": "python_debug", "url": url, "name": "Django DEBUG=True — halaman error teknis terekspos", "severity": "high", "cwe": "CWE-489",
            "cvss": 7.5,
            "evidence": f"URL: {url}\nHTTP {resp.status_code}\nPenanda: {m.group(0)[:120]}\nHalaman error Django debug membocorkan konfigurasi, URLconf, dan potensi variabel sensitif.",
            "meta": {"url": url, "status": resp.status_code},
        })
        if log:
            log(f"  Python/Django: DEBUG error page terekspos di {url}")
        return


async def _check_django_admin(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    for path in ("/admin/login/", "/admin"):
        url = root + path
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code not in (200, 301, 302):
            continue
        text = resp.text[:20_000] if resp.status_code == 200 else ""
        loc = resp.headers.get("location") or ""
        looks = resp.status_code == 200 and bool(re.search(r"(?i)django (site )?admin|django administration|csrfmiddlewaretoken", text)) or (resp.status_code in (301, 302) and "/admin" in loc)
        if not looks:
            continue
        if resp.status_code == 200 and re.search(r"(?i)django (site )?admin|django administration", text):
            # sudah halaman login admin → tidak perlu cek /admin lagi
            pass
        _record(ctx, {
            "kind": "python_admin", "url": url, "name": "Django admin panel terekspos", "severity": "info", "cwe": "CWE-200",
            "cvss": 0.0,
            "evidence": f"URL: {url}\nHTTP {resp.status_code}" + (f" · Location: {loc[:200]}" if loc else "") + "\nHalaman login Django admin dapat dijangkau dari publik.",
            "meta": {"url": url, "status": resp.status_code},
        })
        _asset(ctx, url, "endpoint", source="django-admin")
        if log:
            log(f"  Python/Django: admin panel ditemukan di {url} (HTTP {resp.status_code})")
        return


async def _check_werkzeug(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    url = base_url.rstrip("/") + "/console"
    try:
        resp = await client.get(url, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        return
    text = resp.text[:100_000] if resp.status_code in (200, 302) else ""
    loc = resp.headers.get("location") or ""
    if "/*" in loc and "werkzeug" in (text + loc).lower() and "__debugger__" in loc:
        text = loc
    if resp.status_code in (200, 302) and (WERKZEUG_RX.search(text) or "__debugger__" in loc):
        _record(ctx, {
            "kind": "python_werkzeug", "url": url, "name": "Werkzeug interactive debugger console aktif", "severity": "high", "cwe": "CWE-749",
            "cvss": 9.8,
            "evidence": f"URL: {url}\nHTTP {resp.status_code}" + (f" · Location: {loc[:200]}" if loc else "") + "\nHalaman debug interactif Werkzeug (Flask) dapat diakses; eksekusi kode Python via console berpotensi RCE.",
            "meta": {"url": url, "status": resp.status_code},
        })
        _asset(ctx, url, "endpoint", source="werkzeug-console")
        if log:
            log(f"  Python/Flask: Werkzeug console TEREKSPOS di {url}")


async def _check_source_files(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    for path, label, severity in SOURCE_CHECKS:
        url = root + path
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        ctype = (resp.headers.get("content-type") or "").lower()
        if "html" in ctype:
            continue
        try:
            text = resp.text[:50_000]
        except Exception:
            continue
        low = text[:400].lstrip().lower()
        if low.startswith(("<!doctype", "<html")):
            continue
        if path == "/requirements.txt":
            matched = bool(re.search(r"(?m)^[A-Za-z0-9_.-]+(?:\[[^\]]+\])?(?:==|>=|~=|<=)[\w.*+-]+", text)) and not low.startswith("{")
        elif path in ("/manage.py",):
            matched = "django" in text[:3000].lower() and "settings" in text[:3000].lower() and ("import" in text[:3000] or "def main" in text[:3000])
        elif path == "/wsgi.py":
            matched = "django" in text[:3000].lower() and "application" in text[:3000] and "import" in text[:3000]
        else:
            matched = bool(re.search(r"(?m)^\s*(?:SECRET_KEY|DEBUG|DATABASES|ALLOWED_HOSTS|SQLALCHEMY_DATABASE_URI|import\s+\w+|from\s+\w+\s+import)\b", text[:5000])) and ("=" in text[:5000] or "import" in text[:5000])
            matched = matched and not low.startswith(("{", "[", "<"))
        if not matched:
            continue
        _record(ctx, {
            "kind": "python_source", "url": url, "path": path, "name": label, "severity": severity, "cwe": "CWE-538",
            "cvss": {"high": 8.2, "medium": 6.5, "low": 3.7}.get(severity, 5.3),
            "evidence": f"URL: {url}\nHTTP 200 · Content-Type: {ctype.split(';')[0] or '-'} · Length: {len(resp.content)}\nFile source/konfigurasi Python dapat diunduh publik.",
            "meta": {"url": url, "path": path},
        })
        _asset(ctx, url, "http", status=200, length=len(resp.content), title=label)
        if log:
            log(f"  Python: {label} → {url}")


async def _check_fastapi_docs(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    for path, label, severity in FASTAPI_DOCS:
        url = root + path
        try:
            resp = await client.get(url, headers={"Accept": "application/json, text/html, */*"}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        ctype = (resp.headers.get("content-type") or "").lower()
        text = resp.text[:300_000]
        matched = False
        detail = ""
        if path == "/openapi.json":
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
                matched = True
                detail = f"openapi {data.get('openapi') or data.get('swagger')} · {len(data.get('paths') or {})} path · title: {(data.get('info') or {}).get('title', '-')}"
        elif path == "/docs":
            matched = bool(re.search(r"(?i)swagger[- ]ui|swagger-ui-bundle|/openapi\.json", text[:10_000])) and "html" in ctype
            detail = "Halaman Swagger UI"
        elif path == "/redoc":
            matched = bool(re.search(r"(?i)redoc|redoc\.standalone", text[:10_000])) and "html" in ctype
            detail = "Halaman ReDoc"
        if not matched:
            continue
        _record(ctx, {
            "kind": "python_fastapi", "url": url, "path": path, "name": label, "severity": severity, "cwe": "CWE-200",
            "cvss": 3.7,
            "evidence": f"URL: {url}\nHTTP 200 · {detail}",
            "meta": {"url": url, "path": path},
        })
        _asset(ctx, url, "endpoint", source="fastapi-docs")
        if log:
            log(f"  Python/FastAPI: {label} → {url}")


async def _check_traversal(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    for path in TRAVERSAL_PATHS:
        url = root + path
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        try:
            text = resp.text[:50_000]
        except Exception:
            continue
        if "root:x:0:0:" in text or "root:*:0:0:" in text or ("[extensions]" in text and "[fonts]" in text):
            _record(ctx, {
                "kind": "python_traversal", "url": url, "name": "Path traversal pada static file handler Python", "severity": "high", "cwe": "CWE-22", "cvss": 7.5,
                "evidence": f"URL: {url}\nHTTP 200 · isi file sistem terekspos.\nKutipan: {text[:200]!r}",
                "meta": {"url": url},
            })
            if log:
                log(f"  Python: path traversal terdeteksi di {url}")
            return


async def _check_ssti(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    try:
        bresp = await client.get(base_url, follow_redirects=False, retry_on_block=False)
        base_text = bresp.text[:100_000] if bresp.status_code < 400 else ""
    except RequestBudgetExceeded:
        raise
    except Exception:
        base_text = ""
    for param in SSTI_PARAMS:
        for engine, payload, expected in PY_SSTI_PAYLOADS:
            url = _set_param(base_url, param, payload)
            try:
                resp = await client.get(url, follow_redirects=False, retry_on_block=False)
            except RequestBudgetExceeded:
                raise
            except Exception:
                continue
            if resp.status_code >= 400:
                continue
            text = resp.text[:100_000]
            if expected in text and payload not in text and expected not in base_text:
                _record(ctx, {
                    "kind": "python_ssti", "url": url, "param": param, "engine": engine,
                    "name": f"Potensi SSTI {engine} pada parameter '{param}'", "severity": "high", "cwe": "CWE-94", "cvss": 8.1,
                    "evidence": f"URL: {url}\nParameter: {param}\nPayload: {payload}\nHasil evaluasi '{expected}' muncul pada respons (payload tidak tampil mentah).",
                    "meta": {"url": url, "param": param, "engine": engine},
                })
                if log:
                    log(f"  Python: potensi SSTI {engine} pada parameter '{param}'")
                return


async def run_python(
    client: HttpClient,
    base_url: str,
    *,
    techs: list[dict[str, Any]] | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Pemeriksaan spesifik Python. Return ``{findings, assets, details}``."""
    tags = _tags(techs)
    if techs and not (tags & PY_TAGS):
        if log:
            log(f"  python checks dilewati (stack terdeteksi: {', '.join(sorted(tags)) or '-'})")
        return {"findings": [], "assets": [], "details": {"skipped": True, "reason": "stack bukan Python", "results": []}}
    ctx: dict[str, Any] = {"results": [], "assets": []}
    budget_hit = False
    for fn in (_check_debug_page, _check_django_admin, _check_werkzeug, _check_source_files, _check_fastapi_docs, _check_traversal, _check_ssti):
        if budget_hit:
            break
        try:
            await fn(client, base_url, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"  python check {fn.__name__} gagal: {str(exc)[:120]}")
    report = {"findings": [], "assets": ctx["assets"], "details": {**ctx, "budget_hit": budget_hit, "skipped": False}}
    report["findings"] = python_findings(report, base_url)
    if log:
        log(f"  python checks selesai: {len(report['findings'])} temuan" + (" (budget request tercapai)" if budget_hit else ""))
    return report


def python_findings(report: dict[str, Any], target: str) -> list[Finding]:
    details = report.get("details") or report
    findings: list[Finding] = []
    for rec in details.get("results") or []:
        findings.append(Finding(
            target=target, module=f"vuln/python/{rec.get('kind', 'check')}", name=rec.get("name") or "Temuan Python",
            severity=rec.get("severity") or "info", confidence="high" if rec.get("severity") in ("high", "medium") else "medium",
            evidence=rec.get("evidence") or "", remediation=REMED.get(rec.get("kind", ""), "Terapkan hardening sesuai praktik terbaik."),
            cwe=rec.get("cwe") or "CWE-200", cvss=rec.get("cvss"), meta=rec.get("meta") or {},
        ))
    return findings
