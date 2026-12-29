"""Pengujian engine scan end-to-end dengan transport tiruan (tanpa jaringan).

Profil ``nik-scan`` berjalan sepenuhnya offline. Profil web dijalankan dengan
``httpx.MockTransport`` sehingga tidak ada satu pun request keluar ke jaringan.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlparse

import httpx

HTML = """<!doctype html><html><head><title>Demo App</title></head>
<body><h1>Hello</h1><a href="/about">About</a><a href="/login">Login</a>
<form action="/search" method="get"><input name="q"></form>
<script src="/static/app.js"></script>
<script>fetch('/api/v1/users'); var x='/graphql';</script>
</body></html>"""

JS = """const api = "/api/v1/items"; fetch('/graphql', {method:'POST'});
const key = "AKIAABCDEFGHIJKLMNOP"; // sourceMappingURL=app.js.map
"""


def _handler(calls: list[tuple[str, str]]):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        path = request.url.path
        headers = {
            "content-type": "text/html; charset=utf-8",
            "server": "nginx",
            "x-powered-by": "Express",
            "set-cookie": "connect.sid=abc; Path=/; HttpOnly",
        }
        if path.endswith(".js"):
            headers["content-type"] = "application/javascript"
            return httpx.Response(200, text=JS, headers=headers)
        if path.endswith(".map"):
            return httpx.Response(404, text="nope")
        if path.startswith("/api/") or path.startswith("/graphql"):
            headers["content-type"] = "application/json"
            return httpx.Response(404, text='{"error":"not found"}', headers=headers)
        if path == "/robots.txt":
            return httpx.Response(
                200,
                text="User-agent: *\nDisallow: /admin\nSitemap: https://app.example.test/sitemap.xml",
                headers={"content-type": "text/plain"},
            )
        if path == "/sitemap.xml":
            return httpx.Response(
                200,
                text="<urlset><url><loc>https://app.example.test/about</loc></url></urlset>",
                headers={"content-type": "application/xml"},
            )
        if path == "/.env":
            return httpx.Response(200, text="APP_KEY=base64:abcdef", headers={"content-type": "text/plain"})
        return httpx.Response(200, text=HTML, headers=headers)

    return handler


def _run(coro, timeout: float = 120.0):
    async def _wrap():
        return await asyncio.wait_for(coro, timeout=timeout)

    return asyncio.run(_wrap())


def test_engine_nik_scan_job_offline():
    from goodseye import db
    from goodseye.core import jobs

    async def _go():
        job = await jobs.manager.submit(
            kind="scan",
            target="NIK batch",
            profile="nik-scan",
            options={
                "source": "test",
                "nik_items": [
                    {"nik": "3201011505900001", "name": "Budi Santoso"},
                    {"nik": "3201015508900002", "name": ""},
                    {"nik": "123", "name": "Invalid"},
                ],
            },
        )
        await job.task
        return job

    job = _run(_go())
    assert job.status == "done", job.error
    assert job.findings_count == 1
    assert job.assets_count == 3
    joined = "\n".join(job.logs)
    assert "▶ [nik]" in joined and "✓ [nik] selesai" in joined
    assert "label dari input pengguna" in joined

    row = jobs.manager.scan_row(job.id)
    assert row is not None
    saved = row["options"].get("_nik_result")
    assert saved and saved["total"] == 3 and saved["valid"] == 2 and saved["invalid"] == 1
    assert saved["results"][0]["name_source"] == "input"
    assert saved["results"][1]["name_source"] is None

    assets = db.query("SELECT kind, value, meta_json FROM assets WHERE scan_id = ? ORDER BY id", (job.id,))
    assert len(assets) == 3 and {a["kind"] for a in assets} == {"nik"}
    findings = db.query("SELECT module, severity, name FROM findings WHERE scan_id = ?", (job.id,))
    assert len(findings) == 1
    assert findings[0]["module"] == "osint/nik" and findings[0]["severity"] == "info"
    assert "2/3 valid" in findings[0]["name"]

    # Profil nik-scan tidak membuat snapshot aset untuk diff.
    snaps = db.query("SELECT id FROM asset_snapshots WHERE scan_id = ?", (job.id,))
    assert snaps == []


def test_engine_nik_scan_without_items_fails():
    from goodseye.core import jobs

    async def _go():
        job = await jobs.manager.submit(kind="scan", target="NIK batch", profile="nik-scan", options={})
        await job.task
        return job

    job = _run(_go())
    assert job.status == "failed"
    assert "tidak ada NIK yang diberikan" in (job.error or "")
    assert "ValueError" in (job.error or "")


def test_engine_web_full_profile_with_mock_transport(monkeypatch):
    from goodseye import db
    from goodseye.core import engine, jobs

    calls: list[tuple[str, str]] = []
    handler = _handler(calls)

    orig_cfc = engine.client_from_config

    def fake_cfc(*, scope=None, auth_profile_name=None, transport=None, **overrides):
        overrides["delay"] = 0.0
        overrides["jitter"] = 0.0
        overrides["retries"] = 0
        return orig_cfc(
            scope=scope,
            auth_profile_name=auth_profile_name,
            transport=httpx.MockTransport(handler),
            **overrides,
        )

    monkeypatch.setattr(engine, "client_from_config", fake_cfc)
    def fake_plain(**kwargs):
        params = {"delay": 0.0, "jitter": 0.0, "retries": 0, "scope": None, "auth_profile_name": None}
        params.update(kwargs)
        return orig_cfc(transport=httpx.MockTransport(handler), **params)

    monkeypatch.setattr(engine, "plain_client", fake_plain)

    async def _go():
        job = await jobs.manager.submit(
            target="https://app.example.test",
            profile="web-full",
            options={
                "scope": "app.example.test",
                "check_tls": False,
                "check_files": True,
                "check_cors": False,
                "max_pages": 5,
                "max_depth": 1,
                "wordlist_limit": 8,
                "vhost_limit": 4,
                "js_max_files": 4,
                "active_max_params": 2,
                "active_max_points": 2,
                "time_based": False,
                "allow_intrusive": False,
                "template_max_requests": 15,
            },
        )
        await job.task
        return job

    job = _run(_go())
    assert job.status == "done", job.error
    assert calls, "mock transport tidak pernah dipanggil"
    # Semua request hanya ke host dalam scope (tidak ada kebocoran ke host lain).
    hosts = {urlparse(u).hostname for _m, u in calls}
    assert hosts == {"app.example.test"}
    assert any(p == "/robots.txt" for _m, u in calls for p in [urlparse(u).path])

    joined = "\n".join(job.logs)
    for stage in ("probe", "passive", "crawl", "discover", "vhost", "js", "graphql", "templates", "active", "lang"):
        assert f"▶ [{stage}]" in joined
        assert f"✓ [{stage}]" in joined
    assert "Scan selesai:" in joined
    assert "Snapshot aset disimpan" in joined
    assert job.assets_count > 0 and isinstance(job.findings_count, int)

    # Scan web non-NIK menyimpan snapshot aset untuk diff/monitoring.
    snaps = db.query("SELECT id FROM asset_snapshots WHERE scan_id = ?", (job.id,))
    assert 0 < len(snaps) <= job.assets_count

    # Opsi internal tidak boleh mengandung _nik_result untuk scan web.
    row = jobs.manager.scan_row(job.id)
    assert row is not None and "_nik_result" not in row["options"]


def test_engine_rejects_out_of_scope_unknown_profile_and_invalid_target(monkeypatch):
    from goodseye.core import engine, jobs

    calls: list[str] = []

    def fail_handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - tidak boleh dipanggil
        calls.append(str(request.url))
        return httpx.Response(500, text="should not happen")

    orig_cfc = engine.client_from_config

    def fake_cfc(*, scope=None, auth_profile_name=None, transport=None, **overrides):
        overrides.update({"delay": 0.0, "jitter": 0.0, "retries": 0})
        return orig_cfc(scope=scope, auth_profile_name=auth_profile_name, transport=httpx.MockTransport(fail_handler), **overrides)

    monkeypatch.setattr(engine, "client_from_config", fake_cfc)

    async def _go():
        out = await jobs.manager.submit(
            target="https://evil.example.test",
            profile="web-full",
            options={"scope": ["app.example.test"]},
        )
        unknown = await jobs.manager.submit(target="https://app.example.test", profile="tidak-ada", options={"scope": ["app.example.test"]})
        invalid = await jobs.manager.submit(target="https://", profile="web-full", options={"scope": ["app.example.test"]})
        await out.task
        await unknown.task
        await invalid.task
        return out, unknown, invalid

    out, unknown, invalid = _run(_go())
    assert out.status == "failed"
    assert "ScopeError" in (out.error or "")
    assert unknown.status == "failed"
    assert "scan profile tidak dikenal" in (unknown.error or "")
    assert invalid.status == "failed"
    assert "target tidak valid" in (invalid.error or "")
    assert calls == []
