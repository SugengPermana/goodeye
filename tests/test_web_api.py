"""Pengujian API web/PWA Goods Eye: aset PWA, guard/CSRF, scan, scope, template, OOB.

Semua request ke dunia luar di-mock atau dihindari (runner palsu / provider
webhook lokal), sehingga suite ini tidak menyentuh jaringan.
"""
from __future__ import annotations

import asyncio
import base64
import io
import json
import time
import zipfile

import httpx
import pytest


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
def _api(client, auth: dict, method: str, path: str, payload=None, *, headers=None, raw: bool = False):
    h = {"X-CSRF-Token": auth["csrf"]}
    if headers:
        h.update(headers)
    kwargs: dict = {"headers": h}
    if method.lower() not in ("get", "head"):
        kwargs["json"] = {} if payload is None else payload
    if raw:
        kwargs.pop("json", None)
    return client.request(method, path, **kwargs)


def _wait_scan(client, scan_id: int, timeout: float = 8.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        r = client.get(f"/api/scans/{scan_id}")
        assert r.status_code == 200, r.text
        last = r.json()["scan"]
        if last["status"] in ("done", "failed", "cancelled"):
            return last
        time.sleep(0.03)
    raise AssertionError(f"scan #{scan_id} tidak selesai tepat waktu: {last}")


def _install_runner(monkeypatch, runner):
    from goodseye.core.jobs import manager

    monkeypatch.setattr(manager, "_runner", runner)


TEMPLATE_YAML = """id: web-test-template
info:
  name: Web Test Template
  severity: medium
  tags:
    - test
    - web
requests:
  - method: GET
    path:
      - "{{BaseURL}}/test"
    matchers:
      - type: status
        status: [200]
"""

ZIP_TEMPLATE_YAML = TEMPLATE_YAML.replace("web-test-template", "zip-test-template").replace(
    "Web Test Template", "Zip Test Template"
)


# ===========================================================================
# PWA & header keamanan
# ===========================================================================
def test_pwa_assets_headers_and_public_routes(web, monkeypatch):
    from goodseye import __version__
    from goodseye.web import app as app_mod

    health = web.get("/healthz")
    assert health.status_code == 200
    h = health.json()
    assert h["status"] == "ok" and h["app"] == "Goods Eye"
    assert h["credit"] == "Developed by Geng" and h["version"] == __version__
    assert h["initialized"] is False and h["time"].endswith("Z")
    assert health.headers["cache-control"] == "no-store"

    csp = health.headers["content-security-policy"]
    assert csp == app_mod.CSP
    assert "default-src 'self'" in csp and "script-src 'self';" in csp
    assert "style-src 'self' 'unsafe-inline'" in csp
    assert "object-src 'none'" in csp and "frame-ancestors 'none'" in csp
    assert "connect-src 'self' ws: wss:" in csp
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"
    assert health.headers["cross-origin-opener-policy"] == "same-origin"
    assert "camera=()" in health.headers["permissions-policy"]
    assert "strict-transport-security" not in health.headers

    # HSTS hanya saat HTTPS (trusted proxy + X-Forwarded-Proto)
    monkeypatch.setenv("GOODSEYE_TRUST_PROXY", "1")
    https_health = web.get("/healthz", headers={"X-Forwarded-Proto": "https"})
    assert https_health.headers.get("strict-transport-security", "").startswith("max-age=31536000")

    manifest = web.get("/manifest.webmanifest")
    assert manifest.status_code == 200
    assert manifest.headers["content-type"].startswith("application/manifest+json")
    assert manifest.headers["cache-control"] == "no-cache"
    m = manifest.json()
    assert m["name"].startswith("Goods Eye") and m["short_name"] == "Goods Eye"
    assert m["display"] == "standalone" and m["start_url"] == "/" and m["scope"] == "/"
    assert m["theme_color"] == "#0B1F26" and m["background_color"] == "#0B1F26"
    icon_srcs = {i["src"] for i in m["icons"]}
    assert {"/static/icon-192.png", "/static/icon-512.png", "/static/icon-maskable-512.png"} <= icon_srcs
    assert any(s.get("url") == "/#nik" for s in m.get("shortcuts") or [])

    sw = web.get("/sw.js")
    assert sw.status_code == 200
    assert sw.headers["content-type"].startswith("application/javascript")
    assert sw.headers["service-worker-allowed"] == "/"
    assert sw.headers["cache-control"] == "no-cache"
    assert "v2.0.0" in sw.text and "/offline.html" in sw.text
    assert "NEVER_CACHE_PREFIXES" in sw.text and "'/api/'" in sw.text and "'/oauth" not in sw.text
    for prefix in ("'/api/'", "'/ws/'", "'/oob/'", "'/login'", "'/logout'", "'/healthz'", "'/sw.js'"):
        assert prefix in sw.text, prefix

    offline = web.get("/offline.html")
    assert offline.status_code == 200 and offline.headers["content-type"].startswith("text/html")
    assert "Goods Eye" in offline.text and "offline" in offline.text.lower()
    assert offline.headers["cache-control"] == "no-store"

    fav = web.get("/favicon.ico")
    assert fav.status_code == 200 and fav.headers["content-type"] == "image/x-icon"
    apple = web.get("/apple-touch-icon.png")
    assert apple.status_code == 200 and apple.headers["content-type"] == "image/png"

    icon = web.get("/static/icon-192.png")
    assert icon.status_code == 200 and icon.headers["content-type"] == "image/png"
    assert icon.headers["cache-control"] == "public, max-age=3600"
    assert icon.headers["x-content-type-options"] == "nosniff"
    assert web.get("/static/icon-maskable-512.png").status_code == 200
    assert web.get("/static/styles.css").status_code == 200
    assert web.get("/static/app.js").status_code == 200
    assert web.get("/static/vendor/xterm.js").status_code == 200
    assert web.get("/static/tidak-ada.js").status_code == 404

    robots = web.get("/robots.txt")
    assert robots.status_code == 200
    assert robots.headers["content-type"].startswith("text/plain")
    assert robots.text == "User-agent: *\nDisallow: /\n"

    # Dokumentasi OpenAPI dimatikan
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert web.get(path).status_code == 404, path

    # Root tanpa sesi → /login; halaman login memakai brand & CSP
    root = web.get("/", follow_redirects=False)
    assert root.status_code == 303 and root.headers["location"] == "/login"
    assert root.headers["cache-control"] == "no-store"
    login = web.get("/login")
    assert login.status_code == 200
    assert "Goods Eye" in login.text and "Developed by Geng" in login.text
    assert login.headers["cache-control"] == "no-store"
    assert login.headers["content-security-policy"] == app_mod.CSP

    # index.html tidak boleh memuat skrip inline (CSP script-src 'self')
    index = web.get("/static/index.html")
    assert index.status_code == 200
    assert "<script src=\"/static/vendor/xterm.js\">" in index.text
    assert "Goods Eye · Developed by Geng" in index.text


# ===========================================================================
# Guard API, CSRF, bentuk error
# ===========================================================================
def test_api_guard_csrf_and_error_shapes(web, auth_client):
    from fastapi.testclient import TestClient

    from goodseye.web.app import create_app

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    # Tanpa login → 401 JSON konsisten
    with TestClient(create_app()) as anon:
        r = anon.get("/api/bootstrap")
        assert r.status_code == 401
        body = r.json()
        assert body["ok"] is False and body["error"] == "Sesi tidak valid atau sudah berakhir. Silakan login kembali."
        assert body["error"] == body["detail"]

    # Method tidak aman tanpa CSRF / CSRF salah → 403
    r = client.post("/api/scopes", json={"engagement": "x", "target": "example.test"})
    assert r.status_code == 403
    assert r.json() == {
        "ok": False,
        "error": "CSRF token tidak valid. Muat ulang halaman.",
        "detail": "CSRF token tidak valid. Muat ulang halaman.",
    }
    r = client.post("/api/scopes", json={}, headers={"X-CSRF-Token": csrf + "salah"})
    assert r.status_code == 403 and r.json()["ok"] is False

    # Body JSON tidak valid / bukan objek / kebesaran / kosong
    r = client.post(
        "/api/scopes",
        content=b"{bukan json",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
    )
    assert r.status_code == 400 and r.json()["error"] == "Body harus berupa JSON yang valid."
    r = client.post("/api/scopes", content=b"[1,2]", headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
    assert r.status_code == 400 and r.json()["error"] == "Body JSON harus berupa objek."
    big = b'{"x":"' + b"a" * (2 * 1024 * 1024) + b'"}'
    r = client.post("/api/scopes", content=big, headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["error"] == "Body JSON terlalu besar."
    # Body kosong → dianggap {} → error validasi route (bukan error parsing)
    r = client.post("/api/nik/parse", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Field nik wajib diisi."

    # Path param invalid → 422 dengan bentuk konsisten
    r = client.get("/api/scans/bukan-angka")
    assert r.status_code == 422
    body = r.json()
    assert body["ok"] is False and body["error"] == "Parameter permintaan tidak valid."
    assert isinstance(body["detail"], list)

    # 404 API → JSON konsisten
    r = client.get("/api/tidak-ada-endpoint")
    assert r.status_code == 404
    assert r.json() == {"ok": False, "error": "Not Found", "detail": "Not Found"}

    # 404 resource
    r = client.get("/api/scans/99999")
    assert r.status_code == 404
    assert r.json() == {"ok": False, "error": "Scan #99999 tidak ditemukan.", "detail": "Scan #99999 tidak ditemukan."}

    # 405 method tidak diizinkan → bentuk error API
    r = client.put("/api/bootstrap", json={}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 405 and r.json()["ok"] is False


# ===========================================================================
# Bootstrap & dashboard
# ===========================================================================
def test_bootstrap_and_dashboard(auth_client):
    from goodseye import auth
    from goodseye.web import routes_ws

    client = auth_client["client"]
    r = client.get("/api/bootstrap")
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True
    assert data["app"]["name"] == "Goods Eye"
    assert data["app"]["brand_line"] == "Goods Eye · Developed by Geng"
    assert data["app"]["version"] and isinstance(data["app"]["year"], int)
    assert data["user"]["id"] == auth_client["user_id"]
    assert data["user"]["username"] == "geng"
    assert data["user"]["totp_enabled"] is False
    assert data["user"]["last_login"] and data["user"]["created_at"]
    assert data["session"]["id"] >= 1 and data["session"]["full_shell"] is False
    assert data["session"]["ip"] == "testclient"
    assert data["session"]["expires_at"]
    assert data["csrf_token"] == auth_client["csrf"]
    names = {p["name"] for p in data["profiles"]}
    assert {"recon-fast", "network-top1000", "web-full", "bugbounty-default", "api-full", "nik-scan"} <= names
    assert data["scan_defaults"]["proxy"] == "" and data["scan_defaults"]["proxy_configured"] is False
    assert data["scan_defaults"]["concurrency"] == 5
    assert data["terminal"]["safe"] is True
    assert data["terminal"]["full"] is bool(routes_ws.POSIX_SHELL_AVAILABLE)
    assert data["terminal"]["full_shell"] is False
    assert data["terminal"]["idle_timeout_seconds"] == 900.0
    assert data["active_scans"] == []
    assert data["nik"]["regions"] == {"provinces": 38, "regencies": 514, "districts": 7285}
    assert data["nik"]["max_items"] == 5000
    assert "tidak dapat diverifikasi" in data["nik"]["disclaimer"]
    assert len(data["wordlists"]) == 15 and "usernames.txt" in data["wordlists"]
    assert data["password_min_length"] == auth.PASSWORD_MIN_LENGTH
    assert data["oob"]["provider"] in ("interactsh_public", "interactsh_self", "webhook")

    dash = client.get("/api/dashboard")
    assert dash.status_code == 200
    d = dash.json()
    assert d["ok"] is True
    stats = d["stats"]
    assert stats["scans"] == 0 and stats["findings"] == 0 and stats["assets"] == 0 and stats["active"] == 0
    assert stats["by_status"] == {}
    assert set(stats["by_severity"]) == {"critical", "high", "medium", "low", "info"}
    assert all(v == 0 for v in stats["by_severity"].values())
    assert stats["asset_kinds"] == []
    assert d["recent_scans"] == [] and d["recent_findings"] == [] and d["live"] == []
    assert d["scheduler"]["running"] is True
    assert d["scheduler"]["interval"] == 60.0


# ===========================================================================
# NIK API & scan offline
# ===========================================================================
def test_nik_api_scan_export_and_detail(auth_client, monkeypatch):
    from goodseye import db
    from goodseye.modules.osint import nik as nik_mod

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    # --- parse ---
    r = client.post(
        "/api/nik/parse",
        json={"nik": "3201011505900001", "name": "Budi Santoso", "reference_date": "2026-01-01"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is True and body["disclaimer"] == nik_mod.DISCLAIMER
    res = body["result"]
    assert res["valid"] is True and res["gender"] == "Laki-laki"
    assert res["birth_date"] == "1990-05-15" and res["age"] == 35
    assert res["province"]["name"] == "Jawa Barat"
    assert res["regency"]["name"] == "Kabupaten Bogor"
    assert res["district"]["name"] == "Cibinong"
    assert res["name"] == "Budi Santoso" and res["name_source"] == "input"
    assert res["birth_year_rule"] == "19yy" and res["errors"] == []

    r = client.post("/api/nik/parse", json={"nik": "3201011505900001"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200
    res = r.json()["result"]
    assert res["valid"] is True and res["name"] == "" and res["name_source"] is None

    r = client.post("/api/nik/parse", json={"nik": "123"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json()["result"]["valid"] is False

    r = client.post(
        "/api/nik/parse",
        json={"nik": "3201011505900001", "reference_date": "15-05-2026"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 400 and "reference_date harus berformat YYYY-MM-DD." in r.json()["error"]

    # --- scan batch (dict, list, string, teks multi-baris, field nik tunggal) ---
    r = client.post(
        "/api/nik/scan",
        json={
            "nik_items": [
                {"nik": "3201011505900001", "name": "Budi Santoso"},
                {"nik": "3201015508900002"},
                "3201010101900003",
            ],
            "reference_date": "2026-01-01",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200, r.text
    batch = r.json()["batch"]
    assert batch["total"] == 3 and batch["valid"] == 3 and batch["invalid"] == 0
    assert batch["gender"] == {"Laki-laki": 2, "Perempuan": 1}
    assert batch["by_province"] == {"Jawa Barat": 3}
    assert [x["name_source"] for x in batch["results"]] == ["input", None, None]
    assert batch["results"][0]["name"] == "Budi Santoso"
    assert batch["results"][1]["name"] == "" and batch["results"][1]["gender"] == "Perempuan"
    assert batch["results"][2]["age"] == 36
    assert batch["disclaimer"] == nik_mod.DISCLAIMER

    r = client.post(
        "/api/nik/scan",
        json={"nik": "3201011505900001", "name": "Label Pengguna"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    batch = r.json()["batch"]
    assert batch["total"] == 1 and batch["results"][0]["name"] == "Label Pengguna"
    assert batch["results"][0]["name_source"] == "input"

    r = client.post(
        "/api/nik/scan",
        json={"text": "3201011505900001,Budi Santoso\n3201015508900002,Siti Aminah"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    batch = r.json()["batch"]
    assert batch["total"] == 2 and batch["valid"] == 2
    assert [x["name"] for x in batch["results"]] == ["Budi Santoso", "Siti Aminah"]
    assert all(x["name_source"] == "input" for x in batch["results"])

    r = client.post("/api/nik/scan", json={}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Tidak ada NIK yang diberikan."

    # --- regions ---
    r = client.get("/api/nik/regions", params={"q": "cibinong", "limit": 10})
    assert r.status_code == 200
    reg = r.json()
    assert reg["ok"] is True and reg["query"] == "cibinong"
    assert reg["stats"] == {"provinces": 38, "regencies": 514, "districts": 7285}
    assert any("Cibinong" in x["name"] for x in reg["regions"])
    assert client.get("/api/nik/regions").json()["regions"] == []

    # --- export langsung (tanpa scan) ---
    r = client.post(
        "/api/nik/export",
        json={"format": "csv", "nik_items": [{"nik": "3201011505900001", "name": "Budi Santoso"}]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
    assert r.headers["content-disposition"].startswith('attachment; filename="goodseye-nik-')
    assert r.headers["content-disposition"].endswith('.csv"')
    assert "3201011505900001" in r.text and "Budi Santoso" in r.text

    r = client.post(
        "/api/nik/export",
        json={"format": "json", "nik_items": [{"nik": "3201011505900001"}]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    payload = r.json()
    assert payload["total"] == 1 and payload["results"][0]["nik"] == "3201011505900001"

    r = client.post("/api/nik/export", json={"format": "xml", "nik": "3201011505900001"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Format ekspor harus csv atau json."
    r = client.post("/api/nik/export", json={"format": "json"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Tidak ada NIK yang diberikan untuk diekspor."
    r = client.post("/api/nik/export", json={"format": "json", "scan_id": 9999}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 404 and r.json()["error"] == "Scan #9999 tidak ditemukan."
    r = client.post("/api/nik/export", json={"format": "json", "scan_id": "abc"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "scan_id harus berupa angka bulat."

    # --- job scan NIK lewat engine asli (offline penuh) ---
    r = client.post("/api/scans", json={"profile": "nik-scan", "nik_items": []}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400
    assert r.json()["error"] == "Tidak ada NIK yang diberikan. Isi minimal satu NIK (atau unggah CSV/teks)."

    started = client.post(
        "/api/scans",
        json={
            "profile": "nik-scan",
            "nik_items": [
                {"nik": "3201011505900001", "name": "Budi Santoso"},
                {"nik": "3201015508900002"},
                {"nik": "badnik"},
            ],
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert started.status_code == 201, started.text
    sb = started.json()
    assert sb["ok"] is True and sb["id"] >= 1
    scan = sb["scan"]
    assert scan["profile"] == "nik-scan" and scan["target"] == "NIK ×3"
    assert scan["has_nik_result"] is False and "_nik_result" not in scan["options"]
    scan_id = sb["id"]

    done = _wait_scan(client, scan_id)
    assert done["status"] == "done", done
    assert done["has_nik_result"] is True
    assert "nik_result" in done
    nik_result = done["nik_result"]
    assert nik_result["total"] == 3 and nik_result["valid"] == 2 and nik_result["invalid"] == 1
    assert nik_result["results"][0]["name"] == "Budi Santoso"
    assert nik_result["results"][0]["name_source"] == "input"
    assert nik_result["results"][1]["name"] == "" and nik_result["results"][1]["name_source"] is None
    assert "_nik_result" not in done["options"]
    assert done["findings_count"] == 1 and done["assets_count"] == 3
    # Snapshot tidak dibuat untuk nik-scan
    assert db.query("SELECT id FROM asset_snapshots WHERE scan_id = ?", (scan_id,)) == []

    logs = client.get(f"/api/scans/{scan_id}/logs").json()
    assert logs["ok"] is True and logs["scan_id"] == scan_id and logs["status"] == "done" and logs["live"] is False
    assert logs["lines"] and any("NIK" in line for line in logs["lines"])

    # detail sub-resource
    f = client.get(f"/api/scans/{scan_id}/findings").json()
    assert f["ok"] is True and f["scan_id"] == scan_id and f["total"] == 1
    nf = f["findings"][0]
    assert nf["module"] == "osint/nik" and nf["severity"] == "info"
    assert "2/3 valid" in nf["name"] and "tidak dapat diverifikasi" in nf["evidence"]
    a = client.get(f"/api/scans/{scan_id}/assets").json()
    assert a["ok"] is True and a["scan_id"] == scan_id and a["total"] == 3
    assert {x["kind"] for x in a["assets"]} == {"nik"}
    assert a["assets"][0]["value"] == "3201011505900001"
    assert a["assets"][0]["meta"]["name"] == "Budi Santoso"
    assert a["assets"][0]["meta"]["name_source"] == "input"
    assert a["assets"][1]["meta"]["name_source"] in ("", None)
    assert client.get(f"/api/scans/{scan_id}/findings?severity=parah").status_code == 400
    assert client.get("/api/scans/9999/findings").status_code == 404
    assert client.get("/api/scans/9999/assets").status_code == 404
    assert client.get("/api/scans/9999/logs").status_code == 404
    r = client.post(f"/api/scans/{scan_id}/cancel", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 409 and r.json()["error"] == "Scan tidak sedang berjalan atau sudah selesai."
    assert client.post("/api/scans/9999/cancel", headers={"X-CSRF-Token": csrf}).status_code == 404

    # export dari hasil scan
    r = client.post(
        "/api/nik/export",
        json={"format": "json", "scan_id": scan_id},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith('attachment; filename="goodseye-nik-')
    assert r.json()["total"] == 3
    r = client.post(
        "/api/nik/export",
        json={"format": "csv", "scan_id": scan_id},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200 and "3201011505900001" in r.text

    # daftar scan & filter
    lst = client.get("/api/scans", params={"profile": "nik-scan", "status": "done", "q": "NIK"}).json()
    assert lst["ok"] is True and lst["total"] == 1 and lst["scans"][0]["id"] == scan_id
    assert lst["scans"][0]["has_nik_result"] is True and "nik_result" not in lst["scans"][0]
    assert client.get("/api/scans", params={"limit": 0, "offset": -3}).json()["limit"] == 1
    assert client.get("/api/scans").json()["total"] == 1

    # dashboard menghitung scan
    d = client.get("/api/dashboard").json()
    assert d["stats"]["scans"] == 1 and d["stats"]["by_status"].get("done") == 1
    assert d["stats"]["findings"] == 1 and d["stats"]["assets"] == 3
    assert d["stats"]["by_severity"]["info"] == 1
    assert {"kind": "nik", "count": 3} in d["stats"]["asset_kinds"]
    assert d["recent_scans"][0]["id"] == scan_id


# ===========================================================================
# Scan online dengan runner palsu: opsi, scope, findings, assets, cancel
# ===========================================================================
def test_scan_start_options_scope_findings_and_assets(auth_client, monkeypatch):
    from goodseye.core.findings import Finding
    from goodseye.web import routes_api

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    async def fake_runner(job):
        job.log("runner palsu mulai")
        if job.options.get("silent"):
            return
        variant = str(job.options.get("variant") or "x")
        job.add_finding(Finding(
            target=job.target, module="web/test", name=f"Temuan {variant}",
            severity="high" if variant == "alpha" else "low", confidence="high",
            evidence="bukti uji",
        ))
        job.add_asset({"kind": "subdomain", "value": f"{variant}.example.test", "meta": {"sumber": "uji"}})

    _install_runner(monkeypatch, fake_runner)

    # Validasi dasar profile/target
    r = client.post("/api/scans", json={"profile": "ngawur", "target": "example.test"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "scan profile tidak dikenal: ngawur"
    r = client.post("/api/scans", json={"profile": "recon-fast"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Target wajib diisi."
    r = client.post(
        "/api/scans", json={"profile": "recon-fast", "target": "a" * 2001}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 400 and r.json()["error"] == "Target terlalu panjang."

    # Validasi opsi
    cases = [
        ({"delay": "abc"}, "opsi delay harus berupa angka."),
        ({"delay": -1}, "opsi delay tidak boleh negatif."),
        ({"jitter": "x"}, "opsi jitter harus berupa angka."),
        ({"timeout": 500}, "opsi timeout harus di antara 0 dan 120 detik."),
        ({"timeout": 0}, "opsi timeout harus di antara 0 dan 120 detik."),
        ({"retries": "x"}, "opsi retries harus berupa angka bulat."),
        ({"retries": -1}, "opsi retries tidak boleh negatif."),
        ({"concurrency": -2}, "opsi concurrency tidak boleh negatif."),
        ({"max_requests": "dua"}, "opsi max_requests harus berupa angka bulat."),
        ({"auth_profile": "tidak-ada"}, "auth profile 'tidak-ada' tidak ditemukan."),
    ]
    for options, expected in cases:
        r = client.post(
            "/api/scans",
            json={"profile": "recon-fast", "target": "https://example.test", "scope": ["example.test"], "options": options},
            headers={"X-CSRF-Token": csrf},
        )
        assert r.status_code == 400, (options, r.text)
        assert r.json()["error"] == expected, (options, r.json())
    # Opsi terlalu besar (>64 KB)
    r = client.post(
        "/api/scans",
        json={"profile": "recon-fast", "target": "example.test", "scope": ["example.test"], "options": {"catatan": "x" * 70000}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 400 and r.json()["error"] == "Opsi scan terlalu besar (maks 64 KB)."

    # Scope ditolak → 403 (ScopeError subclass PermissionError)
    r = client.post("/api/scans", json={"profile": "recon-fast", "target": "https://evil.test"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403, r.text
    denied = r.json()
    assert denied["ok"] is False
    assert "Tambahkan aturan scope di menu Scope atau sertakan scope eksplisit." in denied["error"]

    # Scope eksplisit + opsi: kunci terlarang dibuang, tipe dinormalisasi
    r = client.post(
        "/api/scans",
        json={
            "profile": "recon-fast",
            "target": "https://app.example.test/path",
            "scope": "example.test,\n*.example.test",
            "options": {
                "_nik_result": {"rahasia": True},
                "nik_items": ["3201011505900001"],
                "items": ["x"],
                "text": "x",
                "nik": "3201011505900001",
                "name": "Nama",
                "nama": "Nama",
                "retries": 1,
                "variant": "alpha",
            },
            "concurrency": "3",
            "allow_write": "yes",
            "blind": True,
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    scan_id = body["id"]
    assert body["ok"] is True and scan_id >= 1
    assert body["scan"]["profile"] == "recon-fast"
    scan = _wait_scan(client, scan_id)
    assert scan["status"] == "done", scan
    assert scan["options"] == {
        "retries": 1, "variant": "alpha", "concurrency": 3,
        "allow_write": True, "blind": True, "source": "web",
    }
    assert "_nik_result" not in scan["options"] and "name" not in scan["options"]
    assert scan["has_nik_result"] is False and "nik_result" not in scan
    assert scan["findings_count"] == 1 and scan["assets_count"] == 1

    # findings & assets API
    f = client.get("/api/findings", params={"scan_id": scan_id}).json()
    assert f["ok"] is True and f["total"] == 1 and f["limit"] == 50 and f["offset"] == 0
    assert f["by_severity"]["high"] == 1 and f["by_severity"]["low"] == 0
    item = f["findings"][0]
    assert item["name"] == "Temuan alpha" and item["severity"] == "high" and item["severity_rank"] == 3
    assert client.get("/api/findings", params={"severity": "parah"}).status_code == 400
    assert client.get("/api/findings", params={"q": "alpha", "scan_id": scan_id}).json()["total"] == 1
    assert client.get("/api/findings", params={"q": "tidakada"}).json()["total"] == 0
    assert client.get("/api/findings", params={"severity": "low"}).json()["total"] == 0

    a = client.get("/api/assets", params={"scan_id": scan_id, "kind": "subdomain", "q": "alpha"}).json()
    assert a["ok"] is True and a["total"] == 1
    asset = a["assets"][0]
    assert asset["kind"] == "subdomain" and asset["value"] == "alpha.example.test"
    assert asset["meta"] == {"sumber": "uji"} and "meta_json" not in asset
    assert a["kinds"] == [{"kind": "subdomain", "count": 1}]
    assert client.get("/api/assets", params={"kind": "port"}).json()["total"] == 0

    # Scan kedua (variant low) untuk filter & urutan
    r = client.post(
        "/api/scans",
        json={"profile": "recon-fast", "target": "https://app.example.test", "engagement": "acme", "options": {"variant": "beta"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 403  # engagement belum punya scope
    _install_runner(monkeypatch, fake_runner)
    scope_resp = client.post(
        "/api/scopes", json={"engagement": "acme", "target": "example.test"}, headers={"X-CSRF-Token": csrf}
    )
    assert scope_resp.status_code == 201
    r = client.post(
        "/api/scans",
        json={"profile": "recon-fast", "target": "https://app.example.test", "engagement": "acme", "options": {"variant": "beta"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    scan2 = _wait_scan(client, r.json()["id"])
    assert scan2["status"] == "done" and scan2["engagement"] == "acme"

    all_f = client.get("/api/findings").json()
    assert all_f["total"] == 2
    assert [x["severity"] for x in all_f["findings"]] == ["high", "low"]  # urut severity
    assert all_f["by_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0}
    page = client.get("/api/findings", params={"limit": 1, "offset": 1}).json()
    assert page["total"] == 2 and len(page["findings"]) == 1 and page["findings"][0]["severity"] == "low"
    assert page["limit"] == 1 and page["offset"] == 1

    # dashboard terisi
    d = client.get("/api/dashboard").json()
    assert d["stats"]["scans"] == 2 and d["stats"]["findings"] == 2 and d["stats"]["assets"] == 2
    assert d["stats"]["by_severity"]["high"] == 1 and d["stats"]["by_severity"]["low"] == 1
    assert {"kind": "subdomain", "count": 2} in d["stats"]["asset_kinds"]
    assert len(d["recent_scans"]) == 2 and len(d["recent_findings"]) == 2


def test_scan_cancel_running_and_snapshot_missing(auth_client, monkeypatch):
    from goodseye import db
    from goodseye.web import routes_api

    client = auth_client["client"]
    csrf = auth_client["csrf"]
    started_evt = {"n": 0}

    async def slow_runner(job):
        if job.options.get("silent"):
            job.log("selesai tanpa aset")
            return
        started_evt["n"] += 1
        job.log("mulai lambat")
        await asyncio.sleep(30)

    _install_runner(monkeypatch, slow_runner)
    r = client.post(
        "/api/scans",
        json={"profile": "recon-fast", "target": "https://slow.example.test", "scope": ["example.test"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    scan_id = r.json()["id"]
    time.sleep(0.1)
    running = client.get(f"/api/scans/{scan_id}").json()["scan"]
    assert running["status"] == "running" and running["live"] is True
    assert client.get("/api/bootstrap").json()["active_scans"][0]["id"] == scan_id

    r = client.post(f"/api/scans/{scan_id}/cancel", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json() == {"ok": True, "scan_id": scan_id, "cancelled": True}
    cancelled = _wait_scan(client, scan_id)
    assert cancelled["status"] == "cancelled" and cancelled["finished_at"]
    row = db.query_one("SELECT status, finished_at FROM scans WHERE id = ?", (scan_id,))
    assert row["status"] == "cancelled" and row["finished_at"]
    logs = client.get(f"/api/scans/{scan_id}/logs").json()
    assert any("dibatalkan" in line.lower() for line in logs["lines"])
    r = client.post(f"/api/scans/{scan_id}/cancel", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 409

    # Scan selesai tanpa aset: tidak ada snapshot → POST /api/diff menolak
    r = client.post(
        "/api/scans",
        json={"profile": "recon-fast", "target": "https://empty.example.test", "scope": ["example.test"], "options": {"silent": True}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201
    empty_id = r.json()["id"]
    assert _wait_scan(client, empty_id)["status"] == "done"
    r = client.post("/api/diff", json={"from_scan": scan_id, "to_scan": empty_id}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400
    assert r.json()["error"] == f"Snapshot aset untuk scan #{scan_id} belum tersedia."

    # Scan yang tidak pernah ada di DB (from_scan diperiksa lebih dulu)
    r = client.post("/api/diff", json={"from_scan": 9999, "to_scan": empty_id}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 404 and r.json()["error"] == "Scan #9999 tidak ditemukan."


# ===========================================================================
# Scope & auth profile API
# ===========================================================================
def test_scopes_and_auth_profiles_api(auth_client):
    from goodseye.core import authprofiles

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    # --- scopes ---
    g = client.get("/api/scopes").json()
    assert g == {
        "ok": True, "scopes": [], "engagements": [],
        "types": ["domain", "wildcard", "ip", "cidr", "url"],
    }
    bad = [
        ({"target": "example.test"}, "Engagement wajib diisi."),
        ({"engagement": "a" * 121, "target": "example.test"}, "Nama engagement terlalu panjang."),
        ({"engagement": "acme"}, "Target scope wajib diisi."),
        ({"engagement": "acme", "target": "example.test", "type": "galaksi"},
         "Tipe scope tidak dikenal (pilih: domain, wildcard, ip, cidr, url)."),
    ]
    for payload, expected in bad:
        r = client.post("/api/scopes", json=payload, headers={"X-CSRF-Token": csrf})
        assert r.status_code == 400 and r.json()["error"] == expected, payload

    targets = [
        ("acme", "example.test", None, "domain"),
        ("acme", "*.example.test", None, "wildcard"),
        ("acme", "10.0.0.0/24", None, "cidr"),
        ("acme", "203.0.113.7", None, "ip"),
        ("acme", "https://portal.example.test/login", None, "url"),
        ("beta", "beta.example.test", "domain", "domain"),
    ]
    ids = []
    for eng, target, kind, expected_type in targets:
        payload = {"engagement": eng, "target": target}
        if kind:
            payload["type"] = kind
        r = client.post("/api/scopes", json=payload, headers={"X-CSRF-Token": csrf})
        assert r.status_code == 201, r.text
        body = r.json()
        scope = body["scope"]
        assert body["ok"] is True and scope["engagement"] == eng and scope["type"] == expected_type
        ids.append(scope["id"])

    listing = client.get("/api/scopes").json()
    assert len(listing["scopes"]) == 6
    assert {e["engagement"]: e["count"] for e in listing["engagements"]} == {"acme": 5, "beta": 1}
    assert all(s["engagement"] for s in listing["scopes"])
    filtered = client.get("/api/scopes", params={"engagement": "acme"}).json()
    assert len(filtered["scopes"]) == 5 and all(s["engagement"] == "acme" for s in filtered["scopes"])
    assert filtered["engagements"] == [
        {"engagement": "acme", "count": 5},
        {"engagement": "beta", "count": 1},
    ]

    r = client.delete(f"/api/scopes/{ids[-1]}", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json() == {"ok": True, "id": ids[-1]}
    r = client.delete(f"/api/scopes/{ids[-1]}", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 404 and r.json()["error"] == "Scope tidak ditemukan."

    # --- auth profiles ---
    g = client.get("/api/auth-profiles").json()
    assert g["ok"] is True and g["profiles"] == []
    assert g["types"] == ["bearer", "api_key", "header", "cookie", "basic", "form", "oauth2_client"]

    r = client.post("/api/auth-profiles", json={"name": "x", "type": "bearer"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "config auth profile harus berupa objek."
    r = client.post(
        "/api/auth-profiles",
        json={"name": "bad", "type": "bearer", "config": {}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 400 and r.json()["error"] == "bearer membutuhkan token"

    r = client.post(
        "/api/auth-profiles",
        json={"name": "api-bearer", "type": "bearer", "config": {"token": "secret-token-123456"}},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["ok"] is True and body["name"] == "api-bearer"
    profile = body["profile"]
    assert profile["name"] == "api-bearer" and profile["type"] == "bearer"
    assert profile["headers"]["Authorization"] == "Bea…456"
    assert "secret-token-123456" not in r.text

    lst = client.get("/api/auth-profiles").json()
    assert [p["name"] for p in lst["profiles"]] == ["api-bearer"]
    assert authprofiles.load_profile("api-bearer")["headers"]["Authorization"] == "Bearer secret-token-123456"

    r = client.delete("/api/auth-profiles/api-bearer", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json() == {"ok": True, "name": "api-bearer"}
    r = client.delete("/api/auth-profiles/api-bearer", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 404 and r.json()["error"] == "Auth profile 'api-bearer' tidak ditemukan."


# ===========================================================================
# Template API
# ===========================================================================
def test_templates_api_list_validate_import_toggle(auth_client):
    from goodseye.plugins.loader import get_store

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    store = get_store()
    initial = store.list_templates()
    assert len(initial) >= 1
    builtin_ids = {t["id"] for t in initial}

    r = client.get("/api/templates")
    assert r.status_code == 200
    data = r.json()
    assert data["ok"] is True and data["count"] == len(data["templates"]) == len(initial)
    assert isinstance(data["errors"], dict)
    assert all("raw" not in t for t in data["templates"])
    assert all(t["id"] and t["name"] and "enabled" in t for t in data["templates"])
    assert builtin_ids <= {t["id"] for t in data["templates"]}

    # validate
    r = client.post("/api/templates/validate", json={"text": TEMPLATE_YAML}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200
    v = r.json()
    assert v["ok"] is True and v["valid"] is True and v["errors"] == []
    assert v["template"] == {
        "id": "web-test-template", "name": "Web Test Template",
        "severity": "medium", "tags": ["test", "web"], "requests": 1,
    }
    r = client.post("/api/templates/validate", json={"text": "id: [rusak"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200
    v = r.json()
    assert v["ok"] is False and v["valid"] is False and v["errors"] and v["template"] is None
    r = client.post("/api/templates/validate", json={"text": "info:\n  name: x"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json()["ok"] is False
    r = client.post("/api/templates/validate", json={"text": "   "}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Teks template wajib diisi."
    r = client.post("/api/templates/validate", json={"text": "a" * (512 * 1024 + 10)}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Template terlalu besar (maks 512 KB)."

    # import error paths
    r = client.post("/api/templates/import", json={}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Sertakan text, url, atau zip_base64."
    r = client.post("/api/templates/import", json={"text": "   "}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Teks template kosong."
    r = client.post("/api/templates/import", json={"url": "ftp://example.test/a.yaml"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "URL template harus http(s)://."
    r = client.post("/api/templates/import", json={"url": "https://example.test/" + "a" * 2000}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "URL terlalu panjang."
    r = client.post("/api/templates/import", json={"zip_base64": "!!!bukan-base64"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "zip_base64 tidak valid."
    # Body API dibatasi 2 MB, jadi zip_base64 raksasa sudah ditolak di guard
    r = client.post("/api/templates/import", json={"zip_base64": "A" * (8 * 1024 * 1024 + 4)}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 413 and r.json()["error"] == "Body JSON terlalu besar."

    # import text valid
    r = client.post(
        "/api/templates/import",
        json={"text": TEMPLATE_YAML, "filename": "uji-web.yaml"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 201, r.text
    result = r.json()["result"]
    assert r.json()["ok"] is True and result["id"] == "web-test-template"
    assert result["name"] == "Web Test Template" and result["severity"] == "medium"
    assert result["path"].endswith("uji-web.yaml")
    ids_now = {t["id"] for t in store.list_templates()}
    assert "web-test-template" in ids_now

    # import zip valid (satu template valid + satu file rusak)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("zip-ok.yaml", ZIP_TEMPLATE_YAML)
        zf.writestr("zip-rusak.yaml", "id: [tidak valid")
        zf.writestr("../evil.yaml", ZIP_TEMPLATE_YAML)
        zf.writestr("catatan.txt", "bukan template")
    b64 = "data:application/zip;base64," + base64.b64encode(buf.getvalue()).decode()
    r = client.post("/api/templates/import", json={"zip_base64": b64}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 201, r.text
    res = r.json()["result"]
    assert res["imported"] == 1
    by_name = {x["file"]: x for x in res["results"]}
    assert by_name["zip-ok.yaml"]["ok"] is True and by_name["zip-ok.yaml"]["id"] == "zip-test-template"
    assert by_name["zip-rusak.yaml"]["ok"] is False and by_name["zip-rusak.yaml"]["errors"]
    assert by_name["../evil.yaml"]["ok"] is False
    assert "zip-test-template" in {t["id"] for t in store.list_templates()}

    # toggle
    r = client.post("/api/templates/web-test-template/toggle", json={}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and r.json()["error"] == "Field enabled wajib diisi."
    r = client.post(
        "/api/templates/tidak-ada-template/toggle", json={"enabled": True}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 404 and r.json()["error"] == "Template 'tidak-ada-template' tidak ditemukan."
    r = client.post(
        "/api/templates/web-test-template/toggle", json={"enabled": False}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200 and r.json() == {"ok": True, "id": "web-test-template", "enabled": False}
    listed = {t["id"]: t for t in client.get("/api/templates").json()["templates"]}
    assert listed["web-test-template"]["enabled"] is False
    r = client.post(
        "/api/templates/web-test-template/toggle", json={"enabled": "true"}, headers={"X-CSRF-Token": csrf}
    )
    assert r.status_code == 200 and r.json()["enabled"] is True


# ===========================================================================
# OOB API + callback webhook publik
# ===========================================================================
def test_oob_api_and_public_webhook_callback(auth_client):
    from goodseye.core import settings as settings_mod
    from goodseye.core.oob import OOBManager

    client = auth_client["client"]
    csrf = auth_client["csrf"]

    # Arahkan OOB ke provider webhook lewat API settings
    r = client.put(
        "/api/settings/oob",
        json={"provider": "webhook", "callback_base_url": "https://panel.example.test/"},
        headers={"X-CSRF-Token": csrf},
    )
    assert r.status_code == 200, r.text
    assert r.json()["oob"]["provider"] == "webhook"
    assert r.json()["oob"]["callback_base_url"] == "https://panel.example.test"

    g = client.get("/api/oob/status").json()
    assert g["ok"] is True
    assert g["status"]["provider"] == "webhook"
    assert g["providers"] == ["interactsh_public", "interactsh_self", "webhook"]
    assert g["config"]["provider"] == "webhook"

    # test callback (webhook tidak butuh jaringan)
    r = client.post("/api/oob/test", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200, r.text
    result = r.json()["result"]
    assert result["ok"] is True and result["provider"] == "webhook"
    assert result["domain"] == "panel.example.test"
    assert result["url_pattern"].startswith("https://panel.example.test/oob/c/<token>.")

    # sesi webhook aktif buatan manager inti
    mgr = OOBManager()
    session = asyncio.run(mgr.create_session(scan_id=77))
    sid = session["id"]
    corr = session["correlation_id"]
    probe = mgr.new_probe(session, vector="ssrf")
    token = probe["token"]
    assert probe["url"] == f"https://panel.example.test/oob/c/{token}.{corr}"

    # Callback GET dengan query + UA
    cb = client.get(
        f"/oob/c/{token}.{corr}?x=1&nama=budi",
        headers={"User-Agent": "probe-agent/1.0"},
    )
    assert cb.status_code == 200 and cb.text == "ok\n"
    assert cb.headers["content-type"].startswith("text/plain")

    # Callback POST JSON
    cb = client.post(
        f"/oob/c/{token}.{corr}",
        json={"event": "ping", "n": 1},
        headers={"User-Agent": "probe-agent/1.0"},
    )
    assert cb.status_code == 200 and cb.text == "ok\n"

    # Callback POST form-urlencoded
    cb = client.post(
        f"/oob/c/{token}.{corr}",
        data={"a": "1", "b": "dua"},
        headers={"User-Agent": "probe-agent/1.0"},
    )
    assert cb.status_code == 200 and cb.text == "ok\n"

    # Duplikat persis tidak menambah baris
    cb = client.post(
        f"/oob/c/{token}.{corr}",
        data={"a": "1", "b": "dua"},
        headers={"User-Agent": "probe-agent/1.0"},
    )
    assert cb.status_code == 200 and cb.text == "ok\n"

    # Token tidak dikenal / terlalu panjang
    cb = client.get("/oob/c/tidakada.deadbeef")
    assert cb.status_code == 404 and cb.text == "not found\n"
    cb = client.get("/oob/c/" + "a" * 201)
    assert cb.status_code == 404 and cb.json() == {"ok": False}

    # API sesi & interaksi
    sessions = client.get("/api/oob/sessions").json()
    assert sessions["ok"] is True and sessions["include_closed"] is False
    mine = [s for s in sessions["sessions"] if s["id"] == sid]
    assert len(mine) == 1 and mine[0]["interaction_count"] == 3
    assert mine[0]["provider"] == "webhook" and mine[0]["scan_id"] == 77

    inter = client.get("/api/oob/interactions", params={"session_id": sid, "limit": 10}).json()
    assert inter["ok"] is True and inter["limit"] == 10 and len(inter["interactions"]) == 3
    raws = [json.loads(i["raw"]) for i in inter["interactions"]]
    assert any(r.get("query") == {"x": "1", "nama": "budi"} for r in raws)
    assert any(r.get("json") == {"event": "ping", "n": 1} for r in raws)
    assert any(r.get("form") == {"a": "1", "b": "dua"} for r in raws)
    assert all(i["probe_token"] == token for i in inter["interactions"])
    assert [i["protocol"] for i in inter["interactions"]] == ["post", "post", "get"]
    assert any("probe-agent/1.0" in r["headers"]["user-agent"] for r in raws)
    assert any(r["headers"]["content-type"].startswith("application/json") for r in raws)
    # Terbaru dulu: form adalah yang terakhir masuk
    assert raws[0].get("form") == {"a": "1", "b": "dua"}

    # sessions?all=1 tetap memuat sesi yang sudah ditutup test_callback
    all_sessions = client.get("/api/oob/sessions", params={"all": True, "limit": 50}).json()
    assert all_sessions["include_closed"] is True and len(all_sessions["sessions"]) >= 2

    # Tutup sesi
    r = client.post(f"/api/oob/sessions/{sid}/close", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200 and r.json() == {"ok": True, "id": sid, "closed": True}
    assert all(s["id"] != sid for s in client.get("/api/oob/sessions").json()["sessions"])
    assert any(s["id"] == sid for s in client.get("/api/oob/sessions", params={"all": True}).json()["sessions"])
    r = client.post("/api/oob/sessions/99999/close", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 404 and r.json()["error"] == "Sesi OOB tidak ditemukan."

    # Error provider OOB dari route → 400
    settings_mod.set_oob_config({"provider": "interactsh_self", "self_hosted_url": ""})
    r = client.post("/api/oob/test", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 400 and "self_hosted_url belum diisi" in r.json()["error"]
