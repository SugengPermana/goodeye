"""Pemeriksaan spesifik stack Go (Gin/Echo/Fiber/standard library): pprof, expvar, metrics, error leak, SSTI, path traversal."""
from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from .active import _set_param

GO_TAGS = {"go", "golang", "gin", "echo", "fiber", "gorilla"}

PPROF_CHECKS = [
    ("/debug/pprof/", "Go pprof index terekspos", "medium",
     lambda r: r.status_code == 200 and ("types of profiles available" in r.text[:4000].lower() or ("/debug/pprof/goroutine" in r.text[:4000] or "goroutine?debug=1" in r.text[:4000]))),
    ("/debug/pprof/cmdline", "Go pprof /cmdline membocorkan argumen proses", "medium",
     lambda r: r.status_code == 200 and len(r.text) > 0 and "<html" not in r.text[:200].lower() and "\x00" in r.text[:5000]),
    ("/debug/pprof/goroutine?debug=1", "Go pprof goroutine dump terekspos", "medium",
     lambda r: r.status_code == 200 and "goroutine " in r.text[:200_000] and ("created by " in r.text[:200_000] or "runtime." in r.text[:200_000])),
    ("/debug/pprof/heap?debug=1", "Go pprof heap profile terekspos", "medium",
     lambda r: r.status_code == 200 and ("heap profile:" in r.text[:4000] or "heap/alloc" in r.text[:4000].lower())),
    ("/debug/pprof/allocs?debug=1", "Go pprof allocs profile terekspos", "medium",
     lambda r: r.status_code == 200 and ("allocs profile:" in r.text[:4000] or "heap/alloc" in r.text[:4000].lower())),
    ("/debug/pprof/symbol", "Go pprof /symbol terekspos", "low",
     lambda r: r.status_code == 200 and ("num_symbols" in r.text[:2000] or "text symbol" in r.text[:2000].lower())),
]
TRAVERSAL_PATHS = [
    "/static/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/public/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/assets/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/files/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
    "/static/..%2f..%2f..%2f..%2f..%2fwindows%2fwin.ini",
]
SSTI_PARAMS = ["name", "q", "search", "page", "template", "view", "user", "title"]
GO_SSTI_PAYLOADS = [
    '{{"goodseyeGoSsti"}}',
    '{{printf "%s" "goodseyeGoSsti"}}',
    '{{print "goodseyeGoSsti"}}',
]
STACK_RE = re.compile(r"(?:goroutine \d+ \[(?:running|chan receive|select|IO wait|sleep)[^\]]*\]:|runtime/debug\.Stack|\.go:\d+ \+0x[0-9a-f]+|panic: )")
REMED = {
    "go_pprof": "Jangan ekspos /debug/pprof ke publik; daftarkan di listener internal terpisah atau lindungi dengan autentikasi.",
    "go_expvar": "Matikan expvar (/debug/vars) di produksi atau lindungi dengan autentikasi.",
    "go_metrics": "Batasi endpoint /metrics ke jaringan monitoring internal; jangan ekspos ke internet.",
    "go_error": "Matikan mode debug framework (GIN_MODE=release), tangani panic dengan recovery tanpa mengirim stack trace ke klien.",
    "go_ssti": "Jangan render text/template atau html/template dari input user; gunakan template statis.",
    "go_traversal": "Gunakan filepath.Clean + validasi prefix direktori (filepath.Rel) sebelum membuka file dari input user.",
}


def _tags(techs: list[dict[str, Any]] | None) -> set[str]:
    out: set[str] = set()
    for t in techs or []:
        out.add(str(t.get("name") or "").lower())
        for tag in t.get("tags") or []:
            out.add(str(tag).lower())
    return out


def _asset(ctx: dict[str, Any], url: str, kind: str = "endpoint", **meta: Any) -> None:
    ctx["assets"].append({"kind": kind, "value": url, "meta": {"source": "vuln/go", **meta}})


async def _check_pprof(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    for path, label, severity, test in PPROF_CHECKS:
        url = root + path
        try:
            resp = await client.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        try:
            matched = bool(test(resp))
        except Exception:
            matched = False
        if not matched:
            continue
        ctx["results"].append({
            "kind": "go_pprof", "url": url, "path": path, "name": label, "severity": severity, "cwe": "CWE-200",
            "cvss": {"medium": 5.3, "low": 3.1}.get(severity, 5.3),
            "evidence": f"URL: {url}\nHTTP {resp.status_code} · Length: {len(resp.content)}\nKonten profil/debug Go dapat diakses tanpa autentikasi.",
            "meta": {"url": url, "path": path},
        })
        _asset(ctx, url, "endpoint", source="go-pprof")
        if log:
            log(f"  Go: {label} → {url}")


async def _check_expvar_metrics(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = base_url.rstrip("/")
    # /debug/vars
    url = root + "/debug/vars"
    try:
        resp = await client.get(url, headers={"Accept": "application/json"}, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        resp = None
    if resp is not None and resp.status_code == 200:
        try:
            data = resp.json()
        except ValueError:
            data = None
        if isinstance(data, dict) and ({"cmdline", "memstats", "goroutines"} & set(data.keys())):
            keys = [k for k in data.keys() if k not in ("memstats",)][:20]
            ctx["results"].append({
                "kind": "go_expvar", "url": url, "path": "/debug/vars", "name": "Go expvar (/debug/vars) terekspos", "severity": "medium", "cwe": "CWE-200", "cvss": 5.3,
                "evidence": f"URL: {url}\nHTTP 200 JSON · variabel: {', '.join(keys) or '-'}\nMemuat cmdline/memstats/goroutines internal proses.",
                "meta": {"url": url, "keys": keys},
            })
            _asset(ctx, url, "endpoint", source="go-expvar")
            if log:
                log(f"  Go: expvar terekspos di {url}")
    # /metrics
    murl = root + "/metrics"
    try:
        mresp = await client.get(murl, headers={"Accept": "text/plain"}, follow_redirects=False, retry_on_block=False)
    except RequestBudgetExceeded:
        raise
    except Exception:
        mresp = None
    if mresp is not None and mresp.status_code == 200:
        text = mresp.text[:20_000]
        go_metrics = re.findall(r"(?m)^(go_[a-z_]+|process_[a-z_]+|promhttp_[a-z_]+)", text)
        if go_metrics:
            uniq = sorted(set(go_metrics))[:12]
            ctx["results"].append({
                "kind": "go_metrics", "url": murl, "path": "/metrics", "name": "Endpoint Prometheus /metrics terekspos (Go)", "severity": "medium", "cwe": "CWE-200", "cvss": 5.3,
                "evidence": f"URL: {murl}\nHTTP 200 · metrik Go terdeteksi: {', '.join(uniq)}",
                "meta": {"url": murl, "metrics": uniq},
            })
            _asset(ctx, murl, "endpoint", source="go-metrics")
            if log:
                log(f"  Go: /metrics terekspos ({len(uniq)} metrik Go)")


async def _check_error_leak(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    root = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
    probes = [
        ("/goodseye-nonexistent-" + "a1b2c3", "404"),
        ("/%2567oodseye%2e%2e%2f", "malformed"),
        ("/?debug=1&trace=1", "debug-query"),
    ]
    for path, label in probes:
        url = root + path
        try:
            resp = await client.get(url, headers={"Accept": "*/*"}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            raise
        except Exception:
            continue
        text = resp.text[:100_000]
        m = STACK_RE.search(text)
        if not m:
            continue
        ctx["results"].append({
            "kind": "go_error", "url": url, "name": f"Error/debug leak: stack trace Go terekspos ({label})", "severity": "medium", "cwe": "CWE-209", "cvss": 5.3,
            "evidence": f"URL: {url}\nHTTP {resp.status_code}\nPenanda stack trace: {m.group(0)[:120]}\nKutipan: {text[max(0, m.start() - 80): m.start() + 240]!r}",
            "meta": {"url": url, "status": resp.status_code},
        })
        if log:
            log(f"  Go: stack trace terekspos di {url} (HTTP {resp.status_code})")
        return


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
        if "root:x:0:0:" in text or "root:*:0:0:" in text or ("[extensions]" in text and "[fonts]" in text):
            ctx["results"].append({
                "kind": "go_traversal", "url": url, "name": "Path traversal pada handler file statis Go", "severity": "high", "cwe": "CWE-22", "cvss": 7.5,
                "evidence": f"URL: {url}\nHTTP 200 · isi file sistem terekspos.\nKutipan: {text[:200]!r}",
                "meta": {"url": url},
            })
            if log:
                log(f"  Go: path traversal terdeteksi di {url}")
            return


async def _check_ssti(client: HttpClient, base_url: str, ctx: dict[str, Any], log) -> None:
    try:
        bresp = await client.get(base_url, follow_redirects=False, retry_on_block=False)
        base_text = bresp.text[:100_000] if bresp.status_code < 400 else ""
    except RequestBudgetExceeded:
        raise
    except Exception:
        base_text = ""
    if "goodseyeGoSsti" in base_text:
        return
    for param in SSTI_PARAMS:
        for payload in GO_SSTI_PAYLOADS:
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
            if "goodseyeGoSsti" in text and payload not in text and "goodseyeGoSsti" not in base_text:
                ctx["results"].append({
                    "kind": "go_ssti", "url": url, "param": param, "name": f"Potensi Go template injection pada parameter '{param}'", "severity": "high", "cwe": "CWE-94", "cvss": 8.1,
                    "evidence": f"URL: {url}\nParameter: {param}\nPayload: {payload}\nEkspresi template dievaluasi menjadi 'goodseyeGoSsti' (payload tidak tampil mentah).",
                    "meta": {"url": url, "param": param},
                })
                if log:
                    log(f"  Go: potensi template injection pada parameter '{param}'")
                return


async def run_go(
    client: HttpClient,
    base_url: str,
    *,
    techs: list[dict[str, Any]] | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Pemeriksaan spesifik Go. Return ``{findings, assets, details}``."""
    tags = _tags(techs)
    if techs and not (tags & GO_TAGS):
        if log:
            log(f"  go checks dilewati (stack terdeteksi: {', '.join(sorted(tags)) or '-'})")
        return {"findings": [], "assets": [], "details": {"skipped": True, "reason": "stack bukan Go", "results": []}}
    ctx: dict[str, Any] = {"results": [], "assets": []}
    budget_hit = False
    for fn in (_check_pprof, _check_expvar_metrics, _check_error_leak, _check_traversal, _check_ssti):
        if budget_hit:
            break
        try:
            await fn(client, base_url, ctx, log)
        except RequestBudgetExceeded:
            budget_hit = True
        except Exception as exc:  # noqa: BLE001
            if log:
                log(f"  go check {fn.__name__} gagal: {str(exc)[:120]}")
    report = {"findings": [], "assets": ctx["assets"], "details": {**ctx, "budget_hit": budget_hit, "skipped": False}}
    report["findings"] = go_findings(report, base_url)
    if log:
        log(f"  go checks selesai: {len(report['findings'])} temuan" + (" (budget request tercapai)" if budget_hit else ""))
    return report


def go_findings(report: dict[str, Any], target: str) -> list[Finding]:
    details = report.get("details") or report
    findings: list[Finding] = []
    for rec in details.get("results") or []:
        findings.append(Finding(
            target=target, module=f"vuln/go/{rec.get('kind', 'check')}", name=rec.get("name") or "Temuan Go",
            severity=rec.get("severity") or "info", confidence="high" if rec.get("kind") in ("go_pprof", "go_traversal", "go_error") else "medium",
            evidence=rec.get("evidence") or "", remediation=REMED.get(rec.get("kind", ""), "Terapkan hardening sesuai praktik terbaik."),
            cwe=rec.get("cwe") or "CWE-200", cvss=rec.get("cvss"), meta=rec.get("meta") or {},
        ))
    return findings
