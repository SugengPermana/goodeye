"""Pengujian engine template YAML, store/import, dan diff snapshot."""
from __future__ import annotations

import asyncio
import io
import zipfile
from pathlib import Path

import httpx
import pytest


# ---------------------------------------------------------------------------
# Validasi & normalisasi template
# ---------------------------------------------------------------------------
def _base_template(**overrides):
    tpl = {
        "id": "demo-template",
        "info": {"name": "Demo", "severity": "low", "tags": ["demo"]},
        "requests": [
            {
                "method": "GET",
                "path": ["{{BaseURL}}/demo"],
                "matchers": [{"type": "status", "status": [200]}],
            }
        ],
    }
    tpl.update(overrides)
    return tpl


def test_validate_template_rejects_invalid_inputs():
    from goodseye.core.templates import validate_template

    assert validate_template([]) == ["template harus berupa mapping YAML"]

    errs = validate_template({"id": "x", "info": "no", "requests": []})
    joined = "\n".join(errs)
    assert "id wajib ada" in joined
    assert "info wajib berupa mapping" in joined
    assert "requests wajib" in joined

    tpl = _base_template(id="bad id!")
    tpl["info"] = {"name": "", "severity": "parah", "tags": 123, "cvss": "bukan-angka"}
    tpl["requests"] = [
        {
            "method": "TRACE",
            "path": 123,
            "headers": "x",
            "payloads": ["bukan-mapping"],
            "attack": "aneh",
            "matchers": [{"type": "tidak-ada"}],
            "extractors": [{"type": "tidak-ada"}],
        }
    ]
    errs = validate_template(tpl)
    joined = "\n".join(errs)
    for expected in (
        "id wajib ada",
        "info.name wajib diisi",
        "info.severity wajib",
        "info.tags harus list atau string",
        "info.cvss harus angka",
        "method tidak didukung: TRACE",
        "path harus string atau list string",
        "headers harus mapping",
        "payloads harus mapping",
        "attack tidak dikenal",
        "type tidak dikenal",
    ):
        assert expected in joined, expected

    # path wajib, matcher tidak ada dan extractor tidak ada
    errs = validate_template(_base_template(requests=[{"method": "GET", "matchers": []}]))
    joined = "\n".join(errs)
    assert "path wajib ada" in joined and "matchers wajib berisi minimal satu matcher" in joined

    # payloads tanpa attack
    req = {
        "method": "GET",
        "path": "/",
        "payloads": {"x": ["1"]},
        "matchers": [{"type": "status", "status": [200]}],
    }
    assert any("attack wajib diisi" in e for e in validate_template(_base_template(requests=[req])))

    # berbagai matcher invalid
    bad_matchers = [
        {"type": "status", "status": ["abc"]},
        {"type": "status", "status": ["500-400"]},
        {"type": "status"},
        {"type": "word"},
        {"type": "regex", "regex": ["("]},
        {"type": "size", "size": ["besar"]},
        {"type": "dsl"},
        {"type": "time", "time_ms": 0},
        {"type": "oob", "protocol": ["gopher"]},
        {"type": "binary", "binary": ["zz"]},
        {"type": "header"},
        "bukan-mapping",
    ]
    errs = validate_template(_base_template(requests=[{"method": "GET", "path": "/", "matchers": bad_matchers}]))
    joined = "\n".join(errs)
    for fragment in (
        "status tidak valid",
        "words wajib diisi",
        "regex tidak valid",
        "size harus berisi angka",
        "dsl wajib diisi",
        "time_ms wajib angka > 0",
        "protocol tidak dikenal",
        "binary harus hex valid",
        "headers wajib mapping",
        "harus mapping",
    ):
        assert fragment in joined, fragment

    # extractor invalid
    bad_extractors = [
        {"type": "regex", "name": "", "regex": ["["]},
        {"type": "json", "name": "x"},
        {"type": "kval", "name": "y"},
        {"type": "xpath", "name": "z"},
        "bukan-mapping",
    ]
    errs = validate_template(_base_template(requests=[{"method": "GET", "path": "/", "extractors": bad_extractors}]))
    joined = "\n".join(errs)
    for fragment in ("name wajib diisi", "regex tidak valid", "json wajib diisi", "kval wajib diisi", "type tidak dikenal", "harus mapping"):
        assert fragment in joined, fragment

    # extractor saja tanpa matcher diizinkan
    ok = _base_template(requests=[{"method": "GET", "path": "/", "extractors": [{"type": "regex", "name": "x", "regex": ["a"]}]}])
    assert validate_template(ok) == []


def test_normalize_template_and_rendering():
    from goodseye.core.templates import (
        TemplateError,
        base_variables,
        normalize_template,
        randstr,
        render_template,
    )

    raw = {
        "id": "norm-demo",
        "info": {"name": "Norm", "severity": "moderate", "tags": "a, b, c", "author": "geng"},
        "requests": [
            {
                "path": "{{BaseURL}}/x",
                "headers": ["X-Test: satu", "Authorization: Bearer x"],
                "payloads": {"u": ["admin"]},
                "attack": "batteringram",
                "matchers": [{"type": "STATUS", "status": [200]}],
            }
        ],
    }
    norm = normalize_template(raw)
    assert norm["info"]["severity"] == "medium"
    assert norm["info"]["tags"] == ["a", "b", "c"]
    assert norm["info"]["author"] == ["geng"]
    assert norm["info"]["intrusive"] is False
    assert norm["requests"][0]["method"] == "GET"
    assert norm["requests"][0]["path"] == ["{{BaseURL}}/x"]
    assert norm["requests"][0]["headers"] == {"X-Test": "satu", "Authorization": "Bearer x"}
    assert norm["requests"][0]["attack"] == "batteringram"
    assert norm["requests"][0]["matchers-condition"] == "or"
    assert norm["requests"][0]["matchers"][0]["type"] == "status"
    # input asli tidak dimutasi
    assert raw["info"]["tags"] == "a, b, c" and raw["requests"][0]["path"] == "{{BaseURL}}/x"

    with pytest.raises(TemplateError) as ei:
        normalize_template({"id": "x"})
    assert ei.value.errors

    # bentuk http + intrusive
    alt = normalize_template({
        "id": "alt-demo",
        "info": {"name": "Alt", "severity": "HIGH", "intrusive": True},
        "http": [
            {"path": "/", "matchers": [{"type": "status", "status": [200]}]},
            {"path": ["/a"], "matchers": [{"type": "word", "words": ["x"]}]},
        ],
    })
    assert alt["info"]["severity"] == "high" and alt["info"]["intrusive"] is True
    assert len(alt["requests"]) == 2 and "http" not in alt

    bv = base_variables("https://example.test:8443/base")
    assert bv == {
        "BaseURL": "https://example.test:8443",
        "RootURL": "https://example.test:8443",
        "Hostname": "example.test",
        "Host": "example.test:8443",
        "Port": "8443",
        "Scheme": "https",
        "Path": "/base",
    }
    plain = base_variables("example.test")
    assert plain["BaseURL"] == "http://example.test" and plain["Port"] == "80"
    assert render_template("{{BaseURL}}/{{ randstr }}?q={{tidak_ada}}", {"BaseURL": "http://x.test", "randstr": "abc"}) == "http://x.test/abc?q={{tidak_ada}}"
    assert render_template(None, {}) == ""
    rs = randstr(12)
    assert len(rs) == 12 and rs.isalnum() and rs.islower()


def test_iter_payload_combos():
    from goodseye.core.templates import iter_payload_combos

    assert list(iter_payload_combos(None, "sniper")) == [{}]
    payloads = {"u": ["admin", "user"], "p": ["satu", "dua"]}

    sniper = list(iter_payload_combos(payloads, "sniper"))
    assert len(sniper) == 4
    assert {"u": "admin", "p": ""} in sniper and {"u": "", "p": "dua"} in sniper

    pitchfork = list(iter_payload_combos(payloads, "pitchfork"))
    assert pitchfork == [{"u": "admin", "p": "satu"}, {"u": "user", "p": "dua"}]

    cluster = list(iter_payload_combos(payloads, "clusterbomb"))
    assert len(cluster) == 4 and {"u": "user", "p": "dua"} in cluster

    ram = list(iter_payload_combos(payloads, "batteringram"))
    assert ram == [{"u": "admin", "p": "admin"}, {"u": "user", "p": "user"}]


def test_dsl_sandbox_is_safe_and_useful():
    from goodseye.core.templates import safe_eval_dsl

    ctx = {
        "status_code": 200,
        "body": "Hello Admin portal token=abc123",
        "headers": {"server": "nginx", "content-type": "text/html"},
        "content_length": 34,
        "duration": 1234.0,
        "protocol": "dns",
    }
    assert safe_eval_dsl("status_code == 200 and contains(body, 'Admin')", ctx) is True
    assert safe_eval_dsl("status_code == 404 or len(body) > 10", ctx) is True
    assert safe_eval_dsl("status_code == 404", ctx) is False
    assert safe_eval_dsl("icontains(body, 'admin') and starts_with('nginx', 'ngi')", ctx) is True
    assert safe_eval_dsl("ends_with(body, 'abc123') and regex('token=[a-z0-9]+', body)", ctx) is True
    assert safe_eval_dsl("contains_any(body, 'zzz', 'portal') and contains_all(body, 'Hello', 'Admin')", ctx) is True
    assert safe_eval_dsl("tolower('ABC') == 'abc' and toupper('abc') == 'ABC'", ctx) is True
    assert safe_eval_dsl("md5('abc') == '900150983cd24fb0d6963f7d28e17f72'", ctx) is True
    assert safe_eval_dsl("sha256('abc') == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'", ctx) is True
    assert safe_eval_dsl("base64('abc') == 'YWJj'", ctx) is True
    assert safe_eval_dsl("content_length != 0 and duration > 1000 and protocol == 'dns'", ctx) is True
    assert safe_eval_dsl("int('42') == 42 and float('1.5') > 1 and abs(-2) == 2 and min(1, 2) == 1 and max(1, 2) == 2", ctx) is True
    assert safe_eval_dsl("[1, 2, 3] == [1, 2, 3] and 'a' in ['a', 'b']", ctx) is True

    # percobaan berbahaya harus ditolak (False), bukan dieksekusi
    for evil in (
        "__import__('os').system('echo pwned')",
        "open('/etc/passwd').read()",
        "body.upper() == 'X'",
        "().__class__.__bases__",
        "lambda: 1",
        "eval('1+1')",
        "[x for x in range(3)]",
        "status_code.__class__",
        "headers['server'] == 'nginx'",
        "1 / 0",
        "",
        "x" * 4100,
        "unknown_var == 1",
    ):
        assert safe_eval_dsl(evil, ctx) is False, evil


def test_matchers_and_extractors():
    from goodseye.core.templates import (
        MatchContext,
        evaluate_matcher,
        evaluate_matchers,
        run_extractor,
    )

    body = b'{"user": {"name": "budi", "roles": ["admin", "staff"]}, "id": 42, "ok": true}'
    ctx = MatchContext(
        status_code=200,
        headers={"Content-Type": "application/json", "Server": "nginx/1.24", "X-Powered-By": "Express"},
        body=body,
        duration_ms=1500.0,
        oob=[{"protocol": "dns"}],
    )

    def m(spec):
        return evaluate_matcher(spec, ctx)[0]

    assert m({"type": "status", "status": [200]}) is True
    assert m({"type": "status", "status": ["200-299"]}) is True
    assert m({"type": "status", "status": ["201", "204"]}) is False
    assert m({"type": "status", "status": [200], "negative": True}) is False

    assert m({"type": "word", "words": ["budi", "tidak-ada"]}) is True
    assert m({"type": "word", "words": ["budi", "tidak-ada"], "condition": "and"}) is False
    assert m({"type": "word", "words": ["BUDI"], "case-insensitive": True}) is True
    assert m({"type": "word", "words": ["nginx"], "part": "header"}) is True
    assert m({"type": "word", "words": ["Express"], "part": "all"}) is True

    assert m({"type": "regex", "regex": [r'"id":\s*\d+']}) is True
    assert m({"type": "regex", "regex": [r'"ID":\s*\d+'], "case-insensitive": True}) is True
    assert m({"type": "regex", "regex": ["tidak-ada", "budi"]}) is True
    assert m({"type": "regex", "regex": ["tidak-ada", "juga-tidak"], "condition": "and"}) is False
    assert m({"type": "regex", "regex": [r"(?m)^\{"]}) is True

    assert m({"type": "size", "size": [len(body)]}) is True
    assert m({"type": "size", "size": [len(body) + 1]}) is False

    assert m({"type": "header", "headers": {"server": r"nginx/\d+"}}) is True
    assert m({"type": "header", "headers": {"x-powered-by": "*"}}) is True
    assert m({"type": "header", "headers": {"x-missing": "*"}}) is False
    assert m({"type": "header", "headers": {"server": "nginx", "content-type": "json"}}) is True
    assert m({"type": "header", "headers": {"server": "nginx", "content-type": "html"}}) is False

    assert m({"type": "binary", "binary": ["2275736572"]}) is True  # '"user'
    assert m({"type": "binary", "binary": ["ffff"]}) is False

    assert m({"type": "dsl", "dsl": ["status_code == 200 && contains(body, 'budi')"]}) is False  # && tidak didukung parser aman
    assert m({"type": "dsl", "dsl": ["status_code == 200 and contains(body, 'budi')"]}) is True
    assert m({"type": "dsl", "dsl": ["status_code == 500", "contains(body, 'budi')"], "condition": "or"}) is True
    assert m({"type": "dsl", "dsl": ["status_code == 200", "contains(body, 'budi')"]}) is True  # default and

    assert m({"type": "time", "time_ms": 1000}) is True
    assert m({"type": "time", "time": 2000}) is False
    assert m({"type": "oob", "protocol": ["dns"]}) is True
    assert m({"type": "oob", "protocol": ["http"]}) is False
    assert m({"type": "oob", "protocol": ["any"]}) is True

    ok, details = evaluate_matchers(
        [{"type": "status", "status": [200]}, {"type": "word", "words": ["tidak-ada"]}], "and", ctx
    )
    assert ok is False and len(details) == 2 and details[0].startswith("✓") and details[1].startswith("✗")
    assert evaluate_matchers([], "or", ctx) == (False, [])

    # extractor regex: default grup 1, group eksplisit, finditer
    assert run_extractor({"type": "regex", "regex": [r'"name":\s*"([^"]+)"']}, ctx) == ["budi"]
    assert run_extractor({"type": "regex", "regex": [r'"(admin|staff)"'], "group": 1}, ctx) == ["admin", "staff"]
    assert run_extractor({"type": "regex", "regex": [r'"id":\s*(\d+)'], "part": "body"}, ctx) == ["42"]
    assert run_extractor({"type": "regex", "regex": ["("]}, ctx) == []

    # extractor json
    assert run_extractor({"type": "json", "json": ["user.name", "id", "ok"]}, ctx) == ["budi", "42", "True"]
    assert run_extractor({"type": "json", "json": ["user.roles", "user.roles[1]"]}, ctx) == ["admin", "staff"]
    assert run_extractor({"type": "json", "json": ["user"]}, ctx) == ['{"name": "budi", "roles": ["admin", "staff"]}']
    assert run_extractor({"type": "json", "json": ["tidak.ada"]}, ctx) == []

    # extractor kval (body teks)
    kval_ctx = MatchContext(200, {}, b"server: nginx\nversion=1.2.3\nhost: example.test\n", 10)
    assert run_extractor({"type": "kval", "kval": ["server", "version"]}, kval_ctx) == ["nginx", "1.2.3"]
    assert run_extractor({"type": "kval", "kval": ["host"]}, kval_ctx) == ["example.test"]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------
def test_template_runner_with_mock_transport():
    from goodseye.core.http import client_from_config
    from goodseye.core.scope import ScopeGuard
    from goodseye.core.templates import TemplateError, TemplateRunner

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/.env.local":
            return httpx.Response(200, text="APP_KEY=base64:rahasia\nSECRET_KEY=xyz\n", headers={"content-type": "text/plain"})
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    transport = httpx.MockTransport(handler)
    guard = ScopeGuard([("example.test", "domain")])
    client = client_from_config(scope=guard, transport=transport, delay=0.0, jitter=0.0, retries=0, timeout=2.0, max_requests=50)

    repo = Path(__file__).resolve().parents[1]
    yaml_text = (repo / "goodseye/plugins/templates/exposed-env-file.yaml").read_text(encoding="utf-8")
    from goodseye.plugins.schema import parse_template_text

    template = parse_template_text(yaml_text)

    async def run():
        runner = TemplateRunner(client, allow_intrusive=False, max_requests=30)
        findings = await runner.run(template, "http://example.test")
        await client.aclose()
        return findings

    findings = asyncio.run(run())
    assert len(findings) == 1
    f = findings[0]
    assert f.module == "template:exposed-env-file" and f.severity == "high"
    assert f.target == "http://example.test" and f.meta["template_id"] == "exposed-env-file"
    assert "Request: GET http://example.test/.env.local" in f.evidence
    assert "APP_KEY" in f.evidence
    assert calls == ["/.env", "/.env.production", "/.env.local"]  # stop-at-first-match


def test_template_runner_intrusive_and_budget():
    from goodseye.core.http import client_from_config
    from goodseye.core.scope import ScopeGuard
    from goodseye.core.templates import TemplateError, TemplateRunner

    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, text="ok", headers={"content-type": "text/plain"})

    guard = ScopeGuard([("example.test", "domain")])
    client = client_from_config(
        scope=guard, transport=httpx.MockTransport(handler), delay=0.0, jitter=0.0, retries=0, timeout=2.0, max_requests=50
    )

    intrusive_tpl = {
        "id": "intrusive-demo",
        "info": {"name": "Intrusive Demo", "severity": "medium", "intrusive": True},
        "requests": [{"method": "GET", "path": ["{{BaseURL}}/x"], "matchers": [{"type": "status", "status": [200]}]}],
    }
    many_tpl = {
        "id": "many-paths",
        "info": {"name": "Many", "severity": "info"},
        "requests": [
            {
                "method": "GET",
                "path": [f"{{{{BaseURL}}}}/p{i}" for i in range(5)],
                "matchers": [{"type": "status", "status": [404]}],
            }
        ],
    }
    logs: list[str] = []

    async def run():
        runner = TemplateRunner(client, allow_intrusive=False, max_requests=3, log=logs.append)
        with pytest.raises(TemplateError):
            await runner.run(intrusive_tpl, "http://example.test")
        assert calls == []

        runner2 = TemplateRunner(client, allow_intrusive=True, max_requests=2, log=logs.append)
        assert await runner2.run(intrusive_tpl, "http://example.test")
        calls.clear()
        assert await runner2.run(many_tpl, "http://example.test") == []
        assert calls == ["/p0", "/p1"]  # budget max_requests=2
        assert any("batas 2 request" in line for line in logs)
        await client.aclose()

    asyncio.run(run())

    # payload sniper dijalankan pada URL
    calls2: list[str] = []

    def handler2(request: httpx.Request) -> httpx.Response:
        calls2.append(str(request.url))
        body = "Welcome admin" if request.url.params.get("u") == "admin" else "login gagal"
        return httpx.Response(200, text=body, headers={"content-type": "text/plain"})

    client2 = client_from_config(
        scope=guard, transport=httpx.MockTransport(handler2), delay=0.0, jitter=0.0, retries=0, timeout=2.0, max_requests=50
    )
    tpl = {
        "id": "login-payload",
        "info": {"name": "Login Payload", "severity": "high"},
        "requests": [
            {
                "method": "GET",
                "path": ["{{BaseURL}}/login?u={{u}}&p={{p}}"],
                "attack": "sniper",
                "payloads": {"u": ["admin", "user"], "p": ["satu", "dua"]},
                "matchers": [{"type": "word", "words": ["Welcome admin"]}],
            }
        ],
    }

    async def run2():
        runner = TemplateRunner(client2, max_requests=20)
        result = await runner.run(tpl, "http://example.test")
        await client2.aclose()
        return result

    result = asyncio.run(run2())
    assert len(result) == 1 and result[0].severity == "high"
    assert len(calls2) == 4
    assert any("u=admin&p=" in u for u in calls2)


# ---------------------------------------------------------------------------
# Store, nuclei, import
# ---------------------------------------------------------------------------
def test_template_store_builtin_and_toggle():
    from goodseye.plugins import loader

    store = loader.get_store()
    loaded = store.load_all()
    ids = {t["id"] for t in loaded}
    assert len(loaded) == 17
    for tid in ("exposed-env-file", "directory-listing", "git-config-exposure", "blind-ssrf-oob", "wordpress-user-enum"):
        assert tid in ids
    assert store.errors() == {}

    listed = store.list_templates(include_source=True)
    assert len(listed) == 17
    assert all("raw" not in item for item in store.list_templates())
    env = next(t for t in listed if t["id"] == "exposed-env-file")
    assert env["source"] == "builtin" and env["enabled"] is True and env["severity"] == "high"

    assert len(store.list_templates(severity="high")) >= 3
    assert any(t["id"] == "exposed-env-file" for t in store.list_templates(tags=["secrets"]))
    assert store.set_enabled("directory-listing", False) is True
    assert store.template_enabled("directory-listing") is False
    assert all(t["id"] != "directory-listing" for t in store.list_templates(enabled_only=True))
    assert store.set_enabled("directory-listing", True) is True
    assert store.set_enabled("tidak-ada", False) is False
    assert store.get("exposed-env-file")["id"] == "exposed-env-file"
    assert store.get("tidak-ada") is None


def test_template_store_validate_nuclei_and_import(tmp_path):
    from goodseye.plugins import loader
    from goodseye.plugins.schema import TemplateError

    store = loader.get_store()
    nuclei_yaml = """
id: nuclei-demo
info:
  name: Nuclei Demo
  author: alice
  severity: moderate
  tags: test, demo
  classification:
    cwe-id: CWE-200
    cvss-score: 5.3
http:
  - method: GET
    path:
      - "{{BaseURL}}/demo"
    matchers:
      - type: status
        status: [200, 201]
"""
    ok, errors, tpl = store.validate_text(nuclei_yaml)
    assert ok is True and errors == [] and tpl is not None
    assert tpl["id"] == "nuclei-demo" and tpl["info"]["severity"] == "medium"
    assert tpl["info"]["tags"] == ["test", "demo"] and tpl["info"]["author"] == ["alice"]
    assert tpl["info"]["cwe"] == "CWE-200" and tpl["info"]["cvss"] == 5.3
    assert tpl["requests"][0]["path"] == ["{{BaseURL}}/demo"]

    raw_yaml = """
id: raw-demo
info:
  name: Raw Demo
  author: bob
  severity: low
http:
  - raw:
      - |
        GET /raw HTTP/1.1
        Host: {{Hostname}}
        X-Test: satu
    matchers:
      - type: status
        status: [200]
"""
    ok, errors, raw_tpl = store.validate_text(raw_yaml)
    assert ok is True, errors
    assert raw_tpl["requests"][0]["path"] == ["http://{{Hostname}}/raw"]
    assert raw_tpl["requests"][0]["headers"] == {"X-Test": "satu"}

    ok, errors, _ = store.validate_text("id: [rusak")
    assert ok is False and any("YAML tidak valid" in e for e in errors)
    ok, errors, _ = store.validate_text("id: x\ninfo:\n  name: X\n  severity: high\nrequests: []\n")
    assert ok is False and errors

    # impor template user
    custom = """
id: custom-user-check
info:
  name: Custom User Check
  severity: low
  tags: [custom]
requests:
  - method: GET
    path: ["{{BaseURL}}/custom"]
    matchers:
      - type: status
        status: [200]
"""
    res = store.import_text(custom, "custom.yaml")
    assert res["id"] == "custom-user-check" and res["severity"] == "low" and res["tags"] == ["custom"]
    assert Path(res["path"]).is_file() and "custom-user-check" in Path(res["path"]).read_text(encoding="utf-8")
    listed = {t["id"]: t for t in store.list_templates(include_source=True)}
    assert listed["custom-user-check"]["source"] == "user"
    assert len(store.load_all()) == 18

    with pytest.raises(TemplateError):
        store.import_text("id: rusak\ninfo: {}", "rusak.yaml")

    # template user dengan id sama menimpa bawaan
    override = custom.replace("custom-user-check", "directory-listing").replace("Custom User Check", "Directory Override")
    res2 = store.import_text(override, "override.yaml")
    assert res2["id"] == "directory-listing"
    listed = {t["id"]: t for t in store.list_templates(include_source=True)}
    assert listed["directory-listing"]["name"] == "Directory Override"
    assert listed["directory-listing"]["source"] == "user"

    # validasi file
    f = tmp_path / "tpl.yaml"
    f.write_text(custom, encoding="utf-8")
    ok, errors, tpl = store.validate_file(f)
    assert ok is True and tpl["id"] == "custom-user-check"
    ok, errors, _ = store.validate_file(tmp_path / "tidak-ada.yaml")
    assert ok is False and "tidak ditemukan" in errors[0]


def test_template_store_import_zip_bytes():
    from goodseye.plugins import loader

    store = loader.get_store()

    def make_tpl(tid: str) -> str:
        return (
            f"id: {tid}\ninfo:\n  name: {tid}\n  severity: info\nrequests:\n"
            "  - method: GET\n    path: ['{{BaseURL}}/x']\n    matchers:\n      - type: status\n        status: [200]\n"
        )

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("good-one.yaml", make_tpl("zip-one"))
        zf.writestr("nested/good-two.yml", make_tpl("zip-two"))
        zf.writestr("bad.yaml", "id: rusak\ninfo: {}\n")
        zf.writestr("readme.txt", "bukan template")
        zf.writestr("../evil.yaml", make_tpl("evil"))
    results = store.import_zip_bytes(buf.getvalue())
    by_file = {r["file"]: r for r in results}
    assert set(by_file) == {"good-one.yaml", "nested/good-two.yml", "bad.yaml", "../evil.yaml"}
    assert by_file["good-one.yaml"]["ok"] is True and by_file["good-one.yaml"]["id"] == "zip-one"
    assert by_file["nested/good-two.yml"]["ok"] is True and by_file["nested/good-two.yml"]["id"] == "zip-two"
    assert by_file["bad.yaml"]["ok"] is False and by_file["bad.yaml"]["errors"]
    assert by_file["../evil.yaml"]["ok"] is False and "path tidak aman" in by_file["../evil.yaml"]["errors"][0]

    ids = {t["id"] for t in store.list_templates()}
    assert {"zip-one", "zip-two"} <= ids and "evil" not in ids

    from goodseye.plugins.schema import TemplateError

    with pytest.raises(TemplateError):
        store.import_zip_bytes(b"bukan zip")


# ---------------------------------------------------------------------------
# Diff & snapshot
# ---------------------------------------------------------------------------
def test_normalize_asset_and_snapshot_db():
    from goodseye.core import diff

    assert diff.normalize_asset("bukan dict") is None
    assert diff.normalize_asset({"kind": "nik", "value": "3201011505900001"}) is None
    assert diff.normalize_asset({"kind": "asset", "value": ""}) is None

    sub = diff.normalize_asset({"kind": "subdomain", "value": "API.Example.Test.", "meta": {"source": "x"}})
    assert sub == {"type": "subdomain", "key": "subdomain:api.example.test", "data": {"value": "api.example.test"}}

    port = diff.normalize_asset({"kind": "port", "value": "10.0.0.1:443", "meta": {"service": "https", "banner": "nginx"}})
    assert port["key"] == "port:10.0.0.1:443" and port["data"]["service"] == "https"
    port2 = diff.normalize_asset({"kind": "port", "value": "10.0.0.1", "meta": {"port": 22, "service": "ssh"}})
    assert port2["key"] == "port:10.0.0.1:22"

    http = diff.normalize_asset({
        "kind": "http", "value": "https://example.test/",
        "meta": {"status": 200, "length": 123, "title": "Home", "hash": "abc", "source": "x", "checked_at": "y"},
    })
    assert http["type"] == "http" and http["data"] == {"status": 200, "length": 123, "title": "Home", "hash": "abc"}

    bucket = diff.normalize_asset({"kind": "bucket", "value": "s3://b", "meta": {"provider": "aws", "public": True, "status": 200, "objects": 3}})
    assert bucket["data"]["public"] is True
    secret = diff.normalize_asset({"kind": "secret", "value": "AKIA...", "meta": {"secret_type": "aws", "location": "a.js", "masked": "AKIA…"}})
    assert secret["key"] == "secret:aws:a.js" and secret["type"] == "secret"
    generic = diff.normalize_asset({"kind": "endpoint", "value": "/api/users", "meta": {"status": 200}})
    assert generic["type"] == "endpoint" and generic["key"] == "endpoint:/api/users"

    assets = [
        {"kind": "subdomain", "value": "a.example.test", "meta": {}},
        {"kind": "subdomain", "value": "A.example.test", "meta": {}},
        {"kind": "port", "value": "10.0.0.1:80", "meta": {"service": "http"}},
        {"kind": "nik", "value": "3201011505900001"},
        {"kind": "http", "value": "http://a.example.test/", "meta": {"status": 200, "length": 10, "title": "A", "hash": "h1"}},
    ]
    count = diff.save_snapshot(901, "eng-a", assets)
    assert count == 3
    snap = diff.load_snapshot(901)
    assert set(snap) == {"subdomain:a.example.test", "port:10.0.0.1:80", "http:http://a.example.test/"}
    assert snap["subdomain:a.example.test"]["data"] == {"value": "a.example.test"}


def test_diff_dicts_change_types_and_severity():
    from goodseye.core import diff

    def snap(raw):
        norm = diff.normalize_asset(raw)
        return {norm["key"]: norm}

    old = {}
    old.update(snap({"kind": "http", "value": "http://t.test/admin", "meta": {"status": 403, "length": 10, "title": "Forbidden", "hash": "h1"}}))
    old.update(snap({"kind": "http", "value": "http://t.test/err", "meta": {"status": 200, "length": 20, "title": "Err", "hash": "h2"}}))
    old.update(snap({"kind": "http", "value": "http://t.test/gone", "meta": {"status": 500, "length": 30, "title": "Gone", "hash": "h3"}}))
    old.update(snap({"kind": "port", "value": "10.0.0.1:22", "meta": {"service": "ssh", "banner": "OpenSSH_8"}}))
    old.update(snap({"kind": "tls", "value": "t.test:443", "meta": {"issuer": "Let's Encrypt", "sha256": "aaa"}}))
    old.update(snap({"kind": "bucket", "value": "s3://private-b", "meta": {"provider": "aws", "public": False, "status": 403, "objects": 0}}))
    old.update(snap({"kind": "bucket", "value": "s3://status-b", "meta": {"provider": "aws", "public": False, "status": 403, "objects": 0}}))
    old.update(snap({"kind": "secret", "value": "AKIA1", "meta": {"secret_type": "aws", "location": "a.js", "masked": "AKIA…1"}}))
    old.update(snap({"kind": "endpoint", "value": "/lama", "meta": {"code": 1}}))
    old.update(snap({"kind": "http", "value": "http://t.test/hilang", "meta": {"status": 200, "length": 1, "title": "X", "hash": "x"}}))

    new = {}
    new.update(snap({"kind": "http", "value": "http://t.test/admin", "meta": {"status": 200, "length": 500, "title": "Admin", "hash": "h9"}}))
    new.update(snap({"kind": "http", "value": "http://t.test/err", "meta": {"status": 404, "length": 20, "title": "Err", "hash": "h2"}}))
    new.update(snap({"kind": "http", "value": "http://t.test/gone", "meta": {"status": 502, "length": 30, "title": "Gone", "hash": "h3"}}))
    new.update(snap({"kind": "port", "value": "10.0.0.1:22", "meta": {"service": "http", "banner": "OpenSSH_9"}}))
    new.update(snap({"kind": "tls", "value": "t.test:443", "meta": {"issuer": "Lain", "sha256": "bbb"}}))
    new.update(snap({"kind": "bucket", "value": "s3://private-b", "meta": {"provider": "aws", "public": True, "status": 200, "objects": 7}}))
    new.update(snap({"kind": "bucket", "value": "s3://status-b", "meta": {"provider": "aws", "public": False, "status": 404, "objects": 0}}))
    new.update(snap({"kind": "secret", "value": "AKIA2", "meta": {"secret_type": "aws", "location": "a.js", "masked": "AKIA…2"}}))
    new.update(snap({"kind": "endpoint", "value": "/lama", "meta": {"code": 2}}))
    new.update(snap({"kind": "subdomain", "value": "baru.test", "meta": {}}))
    new.update(snap({"kind": "bucket", "value": "s3://new-private", "meta": {"provider": "aws", "public": False, "status": 200}}))
    new.update(snap({"kind": "http", "value": "http://t.test/baru", "meta": {"status": 200, "length": 5, "title": "B", "hash": "b"}}))

    changes = diff.diff_dicts(old, new)
    by_key = {}
    for ch in changes:
        by_key.setdefault(ch["asset_key"], []).append(ch)

    def types(key):
        return {c["change_type"]: c["severity"] for c in by_key[key]}

    assert types("http:http://t.test/admin") == {
        "http_status_changed": "high",
        "http_title_changed": "low",
        "http_content_changed": "info",
    }
    assert types("http:http://t.test/err")["http_status_changed"] == "medium"
    assert types("http:http://t.test/gone")["http_status_changed"] == "low"
    assert types("port:10.0.0.1:22") == {"service_changed": "medium"}
    assert types("tls:t.test:443") == {"tls_changed": "low"}
    assert types("bucket:s3://private-b") == {"bucket_became_public": "high"}
    assert types("bucket:s3://status-b") == {"bucket_status_changed": "low"}
    assert types("secret:aws:a.js") == {"secret_changed": "high"}
    assert types("endpoint:/lama") == {"endpoint_changed": "info"}
    assert types("http:http://t.test/hilang") == {"removed_http": "low"}
    assert types("subdomain:baru.test") == {"new_subdomain": "low"}
    assert types("bucket:s3://new-private") == {"new_bucket": "medium"}
    assert types("http:http://t.test/baru") == {"new_http": "medium"}

    # urutan severity: high dulu, info terakhir
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [order[c["severity"]] for c in changes]
    assert ranks == sorted(ranks)
    high = [c for c in changes if c["severity"] == "high"]
    assert {c["asset_key"] for c in high} >= {"http:http://t.test/admin", "bucket:s3://private-b", "secret:aws:a.js"}


def test_diff_scans_persist_and_latest_pair():
    from goodseye.core import diff

    old_assets = [
        {"kind": "subdomain", "value": "a.example.test", "meta": {}},
        {"kind": "subdomain", "value": "old.example.test", "meta": {}},
        {"kind": "http", "value": "http://a.example.test/", "meta": {"status": 403, "length": 10, "title": "Forbidden", "hash": "h1"}},
        {"kind": "port", "value": "10.0.0.1:22", "meta": {"service": "ssh", "banner": "v1"}},
        {"kind": "nik", "value": "3201011505900001"},
    ]
    new_assets = [
        {"kind": "subdomain", "value": "a.example.test", "meta": {}},
        {"kind": "http", "value": "http://a.example.test/", "meta": {"status": 200, "length": 100, "title": "Home", "hash": "h2"}},
        {"kind": "port", "value": "10.0.0.1:22", "meta": {"service": "ssh", "banner": "v1"}},
        {"kind": "subdomain", "value": "b.example.test", "meta": {}},
    ]
    assert diff.save_snapshot(101, "eng-1", old_assets) == 4
    assert diff.save_snapshot(102, "eng-1", new_assets) == 4
    assert diff.save_snapshot(201, "eng-2", old_assets) == 4
    assert diff.latest_two_scans() == (102, 201)
    assert diff.latest_two_scans("eng-1") == (101, 102)
    assert diff.latest_two_scans("eng-2") is None
    assert diff.latest_two_scans("eng-tidak-ada") is None

    res = diff.diff_scans(101, 102)
    assert res["engagement"] == "eng-1" and res["from_scan"] == 101 and res["to_scan"] == 102
    assert res["total_old"] == 4 and res["total_new"] == 4
    assert res["summary"].get("high", 0) >= 1
    types = {c["change_type"] for c in res["changes"]}
    assert {
        "new_subdomain",
        "removed_subdomain",
        "http_status_changed",
        "http_title_changed",
        "http_content_changed",
    } <= types
    assert all("message" in c and c["message"] for c in res["changes"])
    admin = [c for c in res["changes"] if c["asset_key"] == "port:10.0.0.1:22"]
    assert admin == []  # tidak berubah

    stored = diff.list_stored_diffs("eng-1")
    assert len(stored) == len(res["changes"])
    assert {r["change_type"] for r in stored} == types
    assert stored[0]["created_at"] and stored[0]["from_scan"] == 101

    new_only = diff.diff_scans(101, 102, save=False)
    assert len(diff.list_stored_diffs("eng-1")) == len(res["changes"])  # tidak menduplikasi
    assert new_only["summary"] == res["summary"]

    # diff ulang dengan save=True mengganti baris lama (tidak duplikat)
    diff.diff_scans(101, 102, save=True)
    assert len(diff.list_stored_diffs("eng-1")) == len(res["changes"])

    # snapshot kosong / scan tak dikenal tidak error
    empty = diff.diff_scans(999, 102, save=False)
    assert empty["total_old"] == 0 and empty["changes"][0]["change_type"].startswith("new_")
