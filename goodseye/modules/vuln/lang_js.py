"""Pemeriksaan spesifik stack JavaScript/TypeScript (Node/Express/Next.js/React/Vue/Angular/NestJS)."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from ..webscan import graphql as gql_mod
from ..webscan import js_analysis
from ..webscan.crawler import normalize_url

JS_TAGS = {"node", "nodejs", "nextjs", "next.js", "react", "vue", "angular", "express", "nestjs", "javascript", "typescript", "js"}

TRAVERSAL_PATHS = [
    "/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/static/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/public/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/assets/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/..%2f..%2f..%2f..%2f..%2fwindows%2fwin.ini",
]
DEBUG_PATHS = [
    ("/metrics", "Endpoint /metrics terekspos (metrik internal)", "medium"),
    ("/json/list", "Node.js inspector /json/list terekspos", "high"),
    ("/json/version", "Node.js inspector /json/version terekspos", "high"),
    ("/_debug", "Endpoint debug terekspos (/_debug)", "low"),
]
LOCK_CHECKS = [
    ("/package.json", "package.json terekspos", "low"),
    ("/package-lock.json", "package-lock.json terekspos", "low"),
    ("/yarn.lock", "yarn.lock terekspos", "low"),
    ("/pnpm-lock.yaml", "pnpm-lock.yaml terekspos", "low"),
    ("/.npmrc", ".npmrc terekspos (potensi token registry)", "high"),
]
PROTO_PAYLOADS = [
    "__proto__[goodseyePolluted]=yes",
    "constructor[prototype][goodseyePolluted]=yes",
    "__proto__.goodseyePolluted=yes",
]
REMED = {
    "js_traversal": "Normalisasi dan validasi path terhadap direktori yang diizinkan; jangan decode input traversal sebelum validasi.",
    "js_debug": "Matikan endpoint inspector/metrics/debug di produksi atau lindungi dengan autentikasi & jaringan internal.",
    "js_lock": "Hapus manifest/lockfile dari document root; rotasi token registry bila .npmrc terekspos.",
    "js_proto": "Gunakan Object.create(null) / Map, tolak key __proto__/constructor/prototype, dan validasi body/query secara ketat.",
    "js_next": "Pastikan buildId & data route tidak membocorkan data sensitif; batasi akses ke halaman yang membutuhkan otorisasi.",
}


def _tags(techs: list[dict[str, Any]] | None) -> set[str]:
    out: set[str] = set()
    for t in techs or []:
        out.add(str(t.get("name") or "").lower())
        for tag in t.get("tags") or []:
            out.add(str(tag).lower())
    return out


def _result(ctx: dict[str, Any], record: dict[str, Any]) -> None:
    ctx["results"].append(record)


def _asset(ctx: dict[str, Any], value: str, kind: str = "endpoint", **meta: Any) -> None:
    ctx["assets"].append({"kind": kind, "value": value, "meta": {"source": "vuln/js", **meta}})


async def _check_locks(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    for path, label, severity in LOCK_CHECKS:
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
        body = resp.text[:300_000] if any(t in ctype for t in ("json", "text", "yaml", "javascript", "")) or not ctype else ""
        if not body:
            continue
        matched = False
        if path == "/package.json":
            try:
                data = json.loads(body)
                matched = isinstance(data, dict) and ("dependencies" in data or "devDependencies" in data or ("name" in data and "version" in data and "scripts" in data))
            except ValueError:
                matched = False
        elif path == "/package-lock.json":
            try:
                data = json.loads(body)
                matched = isinstance(data, dict) and ("lockfileVersion" in data or "packages" in data) and ("dependencies" in data or "packages" in data)
            except ValueError:
                matched = False
        elif path == "/yarn.lock":
            matched = "# yarn lockfile" in body[:2000] or bool(re.search(r"(?m)^[\w@/.-]+@[\^~]?[\d.]+.*:\s*$", body[:4000]))
        elif path == "/pnpm-lock.yaml":
            matched = "lockfileVersion" in body[:3000] and ("dependencies:" in body[:5000] or "packages:" in body[:10000])
        elif path == "/.npmrc":
            matched = "registry" in body[:2000] and ("_authToken" in body[:4000] or "//" in body[:2000]) and "<html" not in body[:300].lower()
        if not matched:
            continue
        _result(ctx, {
            "kind": "js_lock", "url": url, "path": path, "name": label, "severity": severity, "cwe": "CWE-538",
            "cvss": {"high": 8.2, "medium": 5.3, "low": 3.1}.get(severity, 3.1),
            "evidence": f"URL: {url}\nHTTP 200 · Length: {len(resp.content)}\nContent-Type: {ctype.split(';')[0] or '-'}",
            "meta": {"url": url, "path": path},
        })
        _asset(ctx, url, "http", status=200, length=len(resp.content), title=label)
        if log:
            log(f"  JS: {label} → {url}")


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
            text = resp.text[:100_000]
        except Exception:
            continue
        if "root:x:0:0:" in text or "root:*:0:0:" in text or "[extensions]" in text and "[fonts]" in text:
            _result(ctx, {
                "kind": "js_traversal", "url": url, "name": "Path traversal pada static handler (Express/Node)", "severity": "high", "cwe": "CWE-22", "cvss": 7.5,
                "evidence": f"URL: {url}\nHTTP 200 · respons memuat isi file sistem (passwd/win.ini).\nKutipan: {text[:200]!r}",
                "meta": {"url": url},
            })
            if log:
                log(f"  JS: path traversal terdeteksi di {url}")
            return


async def _check_debug(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    for path, label, severity in DEBUG_PATHS:
        url = root + path
        try:
            resp = await client.get(url, headers={"Accept": "application/json, text/plain, */*"}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        text = resp.text[:20_000]
        ctype = (resp.headers.get("content-type") or "").lower()
        matched = False
        extra = ""
        if path == "/metrics":
            has_metric = bool(re.search(r"(?m)^# (HELP|TYPE) ", text)) and ("nodejs_" in text or "process_" in text or "http_requests_total" in text or "prom-client" in text)
            matched = has_metric
            if matched:
                metric_names = re.findall(r"(?m)^([a-z_]+)\{?", text)[:12]
                extra = f"Metrik: {', '.join(metric_names)}"
        elif path in ("/json/list", "/json/version"):
            try:
                data = json.loads(text)
            except ValueError:
                data = None
            if path == "/json/list" and isinstance(data, list) and data and any(isinstance(x, dict) and ("webSocketDebuggerUrl" in x or "devtoolsFrontendUrl" in x) for x in data):
                matched = True
                extra = f"Target debug: {len(data)} (inspector remote aktif — RCE potensial)"
            elif path == "/json/version" and isinstance(data, dict) and ("Browser" in data or "webSocketDebuggerUrl" in data):
                matched = True
                extra = f"Browser: {data.get('Browser', '-')} · protocol: {data.get('Protocol-Version', '-')}"
        elif path == "/_debug":
            matched = resp.status_code == 200 and ("debug" in text.lower() or "debug" in ctype) and "<html" not in text[:200].lower()
        if not matched:
            continue
        _result(ctx, {
            "kind": "js_debug", "url": url, "path": path, "name": label, "severity": severity, "cwe": "CWE-200",
            "cvss": {"high": 9.8, "medium": 5.3, "low": 3.1}.get(severity, 5.3),
            "evidence": f"URL: {url}\nHTTP 200 · Content-Type: {ctype.split(';')[0] or '-'}\n{extra or text[:200]}",
            "meta": {"url": url, "path": path},
        })
        _asset(ctx, url, "endpoint", source="js-debug")
        if log:
            log(f"  JS: {label} → {url}")


async def _check_proto_pollution(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    sep = "&" if "?" in base_url else "?"
    try:
        base_resp = await client.get(base_url, follow_redirects=False, retry_on_block=False)
        base_text = base_resp.text[:100_000] if base_resp.status_code < 400 else ""
    except RequestBudgetExceeded:
        raise
    except Exception:
        base_text = ""
    for payload in PROTO_PAYLOADS:
        url = base_url + sep + payload
        try:
            resp = await client.get(url, headers={"Accept": "application/json, text/html;q=0.9, */*;q=0.8"}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        if resp.status_code >= 400:
            continue
        text = resp.text[:100_000]
        # indikator: properti yang disuntik muncul sebagai properti JSON (bukan sekadar echo query mentah)
        polluted = bool(re.search(r'"goodseyePolluted"\s*:\s*"?yes', text)) and '"goodseyePolluted"' not in base_text
        if polluted and payload not in text:
            _result(ctx, {
                "kind": "js_proto", "url": url, "name": "Indikasi prototype pollution via query parameter", "severity": "medium", "cwe": "CWE-1321", "cvss": 5.3,
                "evidence": f"URL: {url}\nPayload: {payload}\nProperti hasil injeksi muncul di respons (JSON/body) tanpa echo payload mentah.",
                "meta": {"url": url, "payload": payload},
            })
            if log:
                log(f"  JS: indikasi prototype pollution pada {url}")
            return


async def _check_nextjs(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    try:
        resp = await client.get(base_url, follow_redirects=True, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        return
    text = resp.text[:2_000_000] if resp.status_code < 400 else ""
    build_id = ""
    m = re.search(r'"buildId"\s*:\s*"([^"]{4,100})"', text)
    if m:
        build_id = m.group(1)
    else:
        m2 = re.search(r"/_next/static/([^/\"']+)/_buildManifest\.js", text)
        if m2:
            build_id = m2.group(1)
    if not build_id:
        return
    ctx["next_build_id"] = build_id
    data_url = base_url.rstrip("/") + "/_next/data/" + build_id + "/index.json"
    try:
        dresp = await client.get(data_url, headers={"Accept": "application/json"}, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        return
    if dresp.status_code == 200 and "json" in (dresp.headers.get("content-type") or "").lower():
        try:
            data = dresp.json()
        except ValueError:
            data = None
        if isinstance(data, dict) and ("pageProps" in data or "buildId" in data):
            pp = data.get("pageProps") or {}
            keys = list(pp.keys())[:15] if isinstance(pp, dict) else []
            _result(ctx, {
                "kind": "js_next", "url": data_url, "name": "Next.js data route dapat diakses (buildId publik)", "severity": "info", "cwe": "CWE-200",
                "evidence": f"Build ID: {build_id}\nURL: {data_url}\nHTTP 200 JSON · pageProps keys: {', '.join(keys) or '-'}",
                "meta": {"build_id": build_id, "url": data_url, "page_props": keys},
            })
            _asset(ctx, data_url, "endpoint", source="nextjs-data", build_id=build_id)
            if log:
                log(f"  JS/Next.js: buildId={build_id}, data route 200 JSON (pageProps: {len(keys)} key)")


async def run_js(
    client: HttpClient,
    base_url: str,
    *,
    techs: list[dict[str, Any]] | None = None,
    log: Callable[[str], None] | None = None,
    max_js_files: int = 15,
    check_graphql: bool = True,
) -> dict[str, Any]:
    """Pemeriksaan spesifik JS/TS. Return ``{findings, assets, details}``."""
    tags = _tags(techs)
    if techs and not (tags & JS_TAGS):
        if log:
            log(f"  js checks dilewati (stack terdeteksi: {', '.join(sorted(tags)) or '-'})")
        return {"findings": [], "assets": [], "details": {"skipped": True, "reason": "stack bukan JS/TS", "results": []}}
    ctx: dict[str, Any] = {"results": [], "assets": [], "js_report": None, "graphql_report": None}
    budget_hit = False
    # 1) JS bundle + source map + secret extraction
    try:
        js_report = await js_analysis.analyze_js(client, base_url=base_url, max_files=max_js_files, scan_maps=True, log=log)
        ctx["js_report"] = js_report
        ctx["assets"].extend(js_report.get("assets") or [])
        budget_hit = budget_hit or bool(js_report.get("budget_hit"))
    except RequestBudgetExceeded:
        budget_hit = True
    except Exception as exc:  # noqa: BLE001
        if log:
            log(f"  js_analysis gagal: {str(exc)[:120]}")
    for fn in (_check_locks, _check_traversal, _check_debug, _check_proto_pollution, _check_nextjs):
        if budget_hit:
            break
        try:
            await fn(client, base_url, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"  js check {fn.__name__} gagal: {str(exc)[:120]}")
    if check_graphql and not budget_hit:
        try:
            gql_report = await gql_mod.run_graphql(client, base_url, fuzz=True, max_queries=6, log=log)
            ctx["graphql_report"] = gql_report
            ctx["assets"].extend(gql_report.get("assets") or [])
            budget_hit = budget_hit or bool(gql_report.get("budget_hit"))
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"  graphql check gagal: {str(exc)[:120]}")
    report = {"findings": [], "assets": ctx["assets"], "details": {**ctx, "budget_hit": budget_hit, "skipped": False}}
    report["findings"] = js_findings(report, base_url)
    if log:
        log(f"  js checks selesai: {len(report['findings'])} temuan" + (" (budget request tercapai)" if budget_hit else ""))
    return report


def js_findings(report: dict[str, Any], target: str) -> list[Finding]:
    details = report.get("details") or report
    findings: list[Finding] = []
    for rec in details.get("results") or []:
        findings.append(Finding(
            target=target, module=f"vuln/js/{rec.get('kind', 'check')}", name=rec.get("name") or "Temuan JS",
            severity=rec.get("severity") or "info", confidence="high" if rec.get("severity") in ("high", "medium") else "medium",
            evidence=rec.get("evidence") or "", remediation=REMED.get(rec.get("kind", ""), "Terapkan hardening sesuai praktik terbaik."),
            cwe=rec.get("cwe") or "CWE-200", cvss=rec.get("cvss"), meta=rec.get("meta") or {},
        ))
    js_report = details.get("js_report")
    if js_report:
        findings.extend(js_analysis.js_findings(js_report, target))
    gql_report = details.get("graphql_report")
    if gql_report:
        findings.extend(gql_mod.graphql_findings(gql_report, target))
    return findings
