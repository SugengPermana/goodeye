"""Pengujian modul OSINT, webscan, recon, dan portscan dengan MockTransport.

Tidak ada satu pun request jaringan nyata: semua HTTP dilakukan lewat
``httpx.MockTransport`` dan adapter yang butuh API key diuji dengan nilai palsu.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import zipfile

import httpx
import pytest

from goodseye.core.http import HttpClient
from goodseye.core.scope import ScopeGuard

FAKE_GHP = "ghp_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78"


# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------
def _mk_client(handler, *, domains=(), max_requests=3000) -> HttpClient:
    scope = ScopeGuard([(d, "domain") for d in domains], engagement="test") if domains else None
    return HttpClient(
        concurrency=8,
        delay=0.0,
        jitter=0.0,
        timeout=2.0,
        retries=0,
        scope=scope,
        transport=httpx.MockTransport(handler),
        max_requests=max_requests,
    )


# ===========================================================================
# Cloud buckets
# ===========================================================================
def test_cloud_buckets_write_test_uses_supported_http_client_kwargs():
    """Regresi: _write_test harus memakai kwargs HttpClient.request yang didukung."""
    from goodseye.modules.osint.cloud_buckets import BucketChecker

    seen: list[tuple[str, str, bytes]] = []
    target = "https://acme-proof.s3.amazonaws.com/goodseye-proof-abcd1234.txt"

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), request.content))
        if request.method == "PUT":
            return httpx.Response(200, text="")
        if request.method == "DELETE":
            return httpx.Response(204)
        return httpx.Response(405)

    async def run():
        client = _mk_client(handler)
        try:
            res = await BucketChecker(client, allow_write=True)._write_test(target)
        finally:
            await client.aclose()
        return res

    res = asyncio.run(run())
    assert res["tested"] is True and res["writable"] is True
    assert "PUT 200" in res["detail"] and "dihapus" in res["detail"]
    # PUT diikuti DELETE pada URL objek uji yang sama
    assert [m for m, _, _ in seen] == ["PUT", "DELETE"]
    assert seen[0][1] == target and seen[1][1] == target
    assert b"goodseye write-permission test" in seen[0][2]


def test_cloud_buckets_write_test_denied_and_exception():
    from goodseye.modules.osint.cloud_buckets import BucketChecker

    methods: list[str] = []

    def denied(request: httpx.Request) -> httpx.Response:
        methods.append(request.method)
        return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")

    async def run_denied():
        client = _mk_client(denied)
        try:
            return await BucketChecker(client, allow_write=True)._write_test(
                "https://acme.s3.amazonaws.com/proof.txt"
            )
        finally:
            await client.aclose()

    res = asyncio.run(run_denied())
    assert res == {"tested": True, "writable": False, "detail": "PUT 403"}
    assert methods == ["PUT"]  # DELETE tidak dipanggil bila PUT ditolak

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("koneksi ditolak", request=request)

    async def run_boom():
        client = _mk_client(boom)
        try:
            return await BucketChecker(client)._write_test("https://acme.s3.amazonaws.com/proof.txt")
        finally:
            await client.aclose()

    res2 = asyncio.run(run_boom())
    assert res2["tested"] is True and res2["writable"] is False
    assert "koneksi ditolak" in res2["detail"]


_AWS_PUBLIC_XML = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    "<ListBucketResult><Name>alpha</Name><KeyCount>2</KeyCount>"
    "<Contents><Key>a.txt</Key></Contents><Contents><Key>b.txt</Key></Contents>"
    "</ListBucketResult>"
)


def test_cloud_buckets_aws_and_gcs_parsing_variants():
    from goodseye.modules.osint.cloud_buckets import BucketChecker

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        params = request.url.params
        if host == "alpha.s3.amazonaws.com":
            return httpx.Response(200, text=_AWS_PUBLIC_XML, headers={"content-type": "application/xml"})
        if host == "private.s3.amazonaws.com":
            if "acl" in params:
                return httpx.Response(
                    200,
                    text="<AccessControlPolicy><AccessControlList><Grant><Grantee>"
                    "<URI>http://acs.amazonaws.com/groups/global/AllUsers</URI>"
                    "</Grantee></Grant></AccessControlList></AccessControlPolicy>",
                )
            if "tagging" in params:
                return httpx.Response(200, text="<Tagging/>")
            if "policy" in params:
                return httpx.Response(404, text="<Error><Code>NoSuchBucketPolicy</Code></Error>")
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>")
        if host == "regional.s3.amazonaws.com":
            return httpx.Response(
                301,
                text="<Error><Code>PermanentRedirect</Code></Error>",
                headers={"x-amz-bucket-region": "eu-west-1"},
            )
        if host == "regional.s3.eu-west-1.amazonaws.com":
            return httpx.Response(
                200,
                text="<ListBucketResult><KeyCount>1</KeyCount><Contents><Key>x.bin</Key></Contents></ListBucketResult>",
            )
        if host == "fallback.s3.amazonaws.com":
            return httpx.Response(400, text="<Error><Code>InvalidRequest</Code></Error>")
        if host == "s3.amazonaws.com" and path.startswith("/fallback"):
            return httpx.Response(
                200,
                text="<ListBucketResult><KeyCount>1</KeyCount><Contents><Key>f.txt</Key></Contents></ListBucketResult>",
            )
        if host == "missing.s3.amazonaws.com":
            return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")
        # GCS
        if host == "storage.googleapis.com" and path == "/storage/v1/b/gcpub/o":
            return httpx.Response(200, json={"items": [{"name": "index.html"}, {"name": "data.csv"}]})
        if host == "storage.googleapis.com" and path.startswith("/gcpub"):
            return httpx.Response(404, text="not found")
        if host == "storage.googleapis.com" and path == "/storage/v1/b/gcpriv/o":
            return httpx.Response(403, json={"error": {"message": "Access denied."}})
        if host == "storage.googleapis.com" and path.startswith("/gcpriv"):
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        if host == "storage.googleapis.com" and path.startswith("/storage/v1/b/gcfree/o"):
            return httpx.Response(404, json={"error": {"message": "Not found"}})
        return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

    async def run():
        client = _mk_client(handler)
        try:
            checker = BucketChecker(client)
            pub = await checker.check_aws("alpha")
            assert pub["provider"] == "aws" and pub["bucket"] == "alpha"
            assert pub["url"] == "https://alpha.s3.amazonaws.com/"
            assert pub["exists"] is True and pub["public"] is True and pub["listable"] is True
            assert pub["status"] == "public-list" and pub["objects"] == ["a.txt", "b.txt"] and pub["object_count"] == 2

            priv = await checker.check_aws("private", deep=True)
            assert priv["exists"] is True and priv["status"] == "exists-private"
            perms = priv["permissions"]
            assert perms["acl_readable"] is True and perms["public-read-acl"] is True
            assert perms["policy_readable"] is False and perms["tagging_readable"] is True
            # deep permissions menaikkan flag public (dipakai bucket_findings)
            assert priv["public"] is True and priv.get("listable") is None

            reg = await checker.check_aws("regional")
            assert reg["exists"] is True and reg["region"] == "eu-west-1"
            assert reg["status"] == "public-list" and reg["public"] is True and reg["objects"] == ["x.bin"]

            fb = await checker.check_aws("fallback")
            assert fb["exists"] is True and fb["public"] is True
            assert fb["url"] == "https://s3.amazonaws.com/fallback/"

            miss = await checker.check_aws("missing")
            assert miss["exists"] is False and miss["status"] == "not-found" and miss["public"] is False

            gpub = await checker.check_gcs("gcpub")
            assert gpub["provider"] == "gcs" and gpub["exists"] is True and gpub["public"] is True
            assert gpub["listable"] is True and gpub["objects"] == ["index.html", "data.csv"]
            assert gpub["object_count"] == 2 and gpub["status"] == "public-list"
            assert gpub["url"] == "https://storage.googleapis.com/gcpub/"

            gpriv = await checker.check_gcs("gcpriv")
            assert gpriv["exists"] is True and gpriv["public"] is False
            assert gpriv["status"] == "exists-private" and "Access denied" in gpriv["detail"]

            gfree = await checker.check_gcs("gcfree")
            assert gfree["exists"] is False and gfree["status"] == "not-found"

            az = await checker.check("azure", "somecontainer")
            assert az["exists"] is None and az["public"] is False and "account" in az["status"].lower()
            unknown = await checker.check("provideraneh", "x")
            assert unknown["exists"] is None and "tidak dikenal" in unknown["status"]
        finally:
            await client.aclose()

    asyncio.run(run())


def test_cloud_buckets_unreachable_and_write_integration():
    from goodseye.modules.osint.cloud_buckets import BucketChecker

    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("tidak bisa terhubung", request=request)

    async def run_unreachable():
        client = _mk_client(unreachable)
        try:
            res = await BucketChecker(client).check_aws("down")
            assert res["exists"] is None and res["public"] is False and res["status"] == "unreachable"
        finally:
            await client.aclose()

    asyncio.run(run_unreachable())


def test_cloud_buckets_enumerate_and_findings():
    from goodseye.modules.osint import cloud_buckets as cb

    # generate_bucket_names
    assert cb.generate_bucket_names("My Site!", permute=False) == ["my-site"]
    names = cb.generate_bucket_names("acme", extra_words=["%s-backup", "logs", "bad_word!"])
    assert names[0] == "acme"
    assert "acme-backup" in names and "logs-acme" in names and "acme-logs" in names
    assert not any("bad_word" in n or "!" in n for n in names)
    assert cb.generate_bucket_names("a", permute=False) == []  # terlalu pendek
    assert "acme-dev" in cb.generate_bucket_names("acme", extra_words=["dev"])

    xml = '<ListBucketResult><KeyCount>1</KeyCount><Contents><Key>rahasia.txt</Key></Contents></ListBucketResult>'
    methods: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        methods.append((request.method, request.url.host))
        if request.url.host == "acme.s3.amazonaws.com":
            if request.method == "GET":
                return httpx.Response(200, text=xml, headers={"content-type": "application/xml"})
            if request.method == "PUT":
                return httpx.Response(200, text="")
            if request.method == "DELETE":
                return httpx.Response(204)
        return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")

    async def run():
        logs: list[str] = []
        client = _mk_client(handler)
        try:
            report = await cb.enumerate_buckets(
                ["acme"], client, providers=["aws"], permute=False, deep=False,
                allow_write=True, log=logs.append,
            )
        finally:
            await client.aclose()
        return report, logs

    report, logs = asyncio.run(run())
    assert report["names_checked"] == 1 and report["providers"] == ["aws"]
    assert len(report["results"]) == 1 and len(report["existing"]) == 1 and len(report["public"]) == 1
    assert report["write_test_enabled"] is True
    existing = report["existing"][0]
    assert existing["public"] is True and existing["listable"] is True
    assert existing["write_test"]["tested"] is True and existing["write_test"]["writable"] is True
    assert existing["objects"] == ["rahasia.txt"]
    assert [m for m, _ in methods] == ["GET", "PUT", "DELETE"]
    assert all(len(line) > 0 for line in logs) and any("1 cek, 1 ada, 1 publik" in line for line in logs)

    findings = cb.bucket_findings(report, "acme.test")
    assert len(findings) == 1
    f = findings[0]
    assert f.target == "acme.test" and f.module == "osint/cloud_buckets"
    assert f.severity == "critical" and f.cvss == 9.1 and f.cwe == "CWE-284"
    assert "AWS" in f.name and "acme" in f.name and f.meta["writable"] is True
    assert f.remediation and "rahasia.txt" in f.evidence

    # cabang finding sintetis: high (public non-writable), medium (permission-only), info/abaikan
    synthetic = {
        "results": [
            {"provider": "aws", "bucket": "pub", "exists": True, "public": True, "listable": True,
             "status": "public-list", "url": "https://pub.s3.amazonaws.com/", "objects": ["a"], "object_count": 1},
            {"provider": "gcs", "bucket": "perms", "exists": True, "public": False, "listable": False,
             "status": "exists-private", "url": "https://storage.googleapis.com/perms/",
             "permissions": {"public-policy": True}},
            {"provider": "aws", "bucket": "priv", "exists": True, "public": False, "listable": False,
             "status": "exists-private", "url": "https://priv.s3.amazonaws.com/"},
            {"provider": "aws", "bucket": "hilang", "exists": False, "public": True},
        ]
    }
    fs = cb.bucket_findings(synthetic, "t")
    assert [x.severity for x in fs] == ["high", "medium"]
    assert fs[0].cvss == 7.5 and "dapat diakses publik" in fs[0].name and fs[0].meta["writable"] is False
    assert fs[1].cwe == "CWE-732" and fs[1].cvss == 5.3 and "izin publik" in fs[1].name
    assert cb.bucket_findings({}, "t") == []


# ===========================================================================
# Intel
# ===========================================================================
def test_intel_safe_get_json_basic_auth_regression_and_errors():
    """Regresi: auth Basic harus dibangun manual sebagai header (bukan kwargs auth)."""
    from goodseye.modules.osint import intel

    seen_auth: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/basic":
            seen_auth.append(request.headers.get("authorization"))
            return httpx.Response(200, json={"ok": True, "auth": request.headers.get("authorization")})
        if path == "/404":
            return httpx.Response(404, json={"error": "no"})
        if path == "/401":
            return httpx.Response(401)
        if path == "/429":
            return httpx.Response(429)
        if path == "/500":
            return httpx.Response(500, text="err")
        if path == "/text":
            return httpx.Response(200, text="<html>bukan json</html>", headers={"content-type": "text/html"})
        if path == "/boom":
            raise httpx.ConnectError("koneksi ditolak", request=request)
        if path == "/echo":
            return httpx.Response(200, json={"method": request.method, "body": request.content.decode("utf-8", "replace")})
        return httpx.Response(404)

    async def run():
        client = _mk_client(handler)
        base = "https://api.intel.test"
        try:
            data, err = await intel._safe_get_json(client, base + "/basic", auth=("user", "s3cret"))
            assert err is None and data["ok"] is True
            expected = "Basic " + base64.b64encode(b"user:s3cret").decode("ascii")
            assert data["auth"] == expected == seen_auth[0]

            # header Authorization eksplisit tidak ditimpa oleh auth
            data2, err2 = await intel._safe_get_json(
                client, base + "/basic", headers={"Authorization": "Bearer tok"}, auth=("user", "s3cret")
            )
            assert err2 is None and data2["auth"] == "Bearer tok"

            assert await intel._safe_get_json(client, base + "/404") == (None, "tidak ada data (404)")
            assert await intel._safe_get_json(client, base + "/401") == (None, "API key tidak valid (401)")
            assert await intel._safe_get_json(client, base + "/429") == (None, "rate limit / kuota habis (429)")
            assert await intel._safe_get_json(client, base + "/500") == (None, "HTTP 500")
            assert await intel._safe_get_json(client, base + "/text") == (None, "respons bukan JSON")

            data3, err3 = await intel._safe_get_json(client, base + "/echo", method="POST", json_body={"a": 1})
            assert err3 is None and data3["method"] == "POST" and json.loads(data3["body"]) == {"a": 1}

            d4, e4 = await intel._safe_get_json(client, base + "/boom")
            assert d4 is None and e4.startswith("request gagal:") and "koneksi ditolak" in e4
        finally:
            await client.aclose()

    asyncio.run(run())


def test_intel_valid_ip_and_ip_pipeline(monkeypatch):
    from goodseye.modules.osint import intel

    monkeypatch.setattr(intel, "integration", lambda name: "")
    assert intel.valid_ip("203.0.113.10") == "203.0.113.10"
    assert intel.valid_ip(" 2001:db8::1 ") == "2001:db8::1"
    assert intel.valid_ip("bukan-ip") is None and intel.valid_ip("") is None

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        if host == "internetdb.shodan.io":
            if path.endswith("/203.0.113.10"):
                return httpx.Response(200, json={
                    "ports": [443, 80], "hostnames": ["host.contoh.id"], "tags": ["cdn"],
                    "cpes": [], "vulns": ["CVE-2023-0001"], "domains": ["contoh.id"],
                })
            return httpx.Response(404, json={"detail": "No information available"})
        if host == "ip-api.com":
            return httpx.Response(200, json={
                "status": "success", "query": "203.0.113.10", "country": "Indonesia",
                "countryCode": "ID", "regionName": "Jawa Barat", "city": "Bandung",
                "lat": -6.9, "lon": 107.6, "timezone": "Asia/Jakarta", "isp": "PT Contoh",
                "org": "AS64500 Contoh Net", "as": "AS64500 Contoh Net", "asname": "CONTOH",
                "reverse": "host.contoh.id", "mobile": False, "proxy": False, "hosting": True,
            })
        if host == "ipinfo.io":
            return httpx.Response(200, json={
                "ip": "203.0.113.10", "hostname": "host.contoh.id", "city": "Bandung",
                "region": "Jawa Barat", "country": "ID", "org": "AS64500 Contoh Net",
                "loc": "-6.9,107.6", "timezone": "Asia/Jakarta",
            })
        return httpx.Response(404)

    async def run():
        logs: list[str] = []
        client = _mk_client(handler)
        try:
            report = await intel.run_ip_intel(client, "203.0.113.10", log=logs.append)
            assert report["ip"] == "203.0.113.10"
            assert set(report["sources"]) == {"shodan_internetdb", "ip_api", "ipinfo"}
            assert report["sources"]["shodan_internetdb"]["available"] is True
            assert report["open_ports"] == [80, 443]
            assert report["hostnames"] == ["host.contoh.id"]
            assert report["vulns"] == ["CVE-2023-0001"] and report["tags"] == ["cdn"]
            assert report["asn"] == "AS64500" and report.get("as_name") == "Contoh Net"
            assert report["org"] == "AS64500 Contoh Net"
            assert report["geo"]["city"] == "Bandung" and report["geo"]["country"] == "Indonesia"
            assert report["geo"]["lat"] == -6.9 and report["geo"]["lon"] == 107.6
            assert report["sources"]["ipinfo"]["lat"] == "-6.9" and report["sources"]["ipinfo"]["lon"] == "107.6"
            assert any("port terbuka: 80, 443" in line and "CVE-2023-0001" in line for line in logs)

            findings = intel.ip_findings(report, "target-ip")
            assert len(findings) == 1
            f = findings[0]
            assert f.target == "target-ip" and f.module == "osint/intel/ip"
            assert f.severity == "high" and f.cwe == "CWE-1104" and f.cvss == 7.5
            assert "CVE" in f.name and "CVE-2023-0001" in f.evidence and f.meta["ip"] == "203.0.113.10"

            # 404 InternetDB bukan error: tersedia tetapi tanpa data
            empty = await intel.shodan_internetdb(client, "198.51.100.7")
            assert empty["available"] is True and "tidak ada data" in empty["note"]
            assert empty["ports"] == [] and empty["vulns"] == []

            with pytest.raises(ValueError):
                await intel.run_ip_intel(client, "bukan-ip")
        finally:
            await client.aclose()

    asyncio.run(run())
    assert intel.ip_findings({"ip": "203.0.113.10", "sources": {}}, "t") == []


def test_intel_ip_deep_keyed_adapters(monkeypatch):
    from goodseye.modules.osint import intel

    keys = {
        "ipinfo_token": "ITOK",
        "shodan_api_key": "SKEY",
        "censys_api_id": "kid",
        "censys_api_secret": "ksec",
        "virustotal_api_key": "VKEY",
        "abuseipdb_api_key": "AKEY",
        "greynoise_api_key": "GKEY",
    }
    monkeypatch.setattr(intel, "integration", lambda name: keys.get(name, ""))
    seen_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "internetdb.shodan.io":
            return httpx.Response(200, json={"ports": [80], "hostnames": [], "tags": [], "vulns": []})
        if host == "ip-api.com":
            return httpx.Response(200, json={"status": "fail", "message": "private range"})
        if host == "ipinfo.io":
            assert request.url.params.get("token") == "ITOK"
            return httpx.Response(200, json={"ip": "203.0.113.10", "city": "Bandung", "country": "ID"})
        if host == "api.shodan.io":
            assert request.url.params.get("key") == "SKEY"
            return httpx.Response(200, json={
                "org": "Contoh Org", "isp": "Contoh ISP", "asn": "AS64500", "os": "Linux",
                "country_name": "Indonesia", "city": "Bandung", "hostnames": ["s1.contoh.id"],
                "domains": ["contoh.id"], "tags": ["database"],
                "data": [{"port": 22, "product": "OpenSSH", "version": "9.0", "_shodan": {"module": "ssh"}}],
                "vulns": {"CVE-2024-0001": {"cvss": 9.8}},
            })
        if host == "search.censys.io":
            seen_headers["censys_auth"] = request.headers.get("authorization", "")
            return httpx.Response(200, json={"result": {
                "services": [{"port": 443, "service_name": "HTTPS", "transport_protocol": "TCP"}],
                "autonomous_system": {"asn": 64500, "name": "Contoh"},
                "location": {"country": "Indonesia"}, "labels": ["cloud"],
            }})
        if host == "www.virustotal.com":
            seen_headers["vt_key"] = request.headers.get("x-apikey", "")
            return httpx.Response(200, json={"data": {"attributes": {
                "asn": 64500, "as_owner": "Contoh", "country": "ID", "reputation": -5,
                "last_analysis_stats": {"malicious": 3, "harmless": 60},
                "last_dns_records": [{"type": "A", "value": "a.contoh.id"}],
            }}})
        if host == "api.abuseipdb.com":
            seen_headers["abuse_key"] = request.headers.get("key", "")
            assert request.url.params.get("ipAddress") == "203.0.113.10"
            return httpx.Response(200, json={"data": {
                "abuseConfidenceScore": 80, "totalReports": 12, "usageType": "Data Center",
                "isp": "ISP", "domain": "contoh.id", "countryCode": "ID", "isTor": False,
            }})
        if host == "api.greynoise.io":
            seen_headers["gn_key"] = request.headers.get("key", "")
            return httpx.Response(200, json={
                "noise": True, "riot": False, "classification": "malicious", "name": "Scanner",
                "last_seen": "2026-01-01", "link": "https://viz.greynoise.io/ip/203.0.113.10",
            })
        return httpx.Response(404)

    async def run():
        client = _mk_client(handler)
        try:
            report = await intel.run_ip_intel(client, "203.0.113.10", deep=True)
        finally:
            await client.aclose()
        return report

    report = asyncio.run(run())
    src = report["sources"]
    assert {"shodan_api", "censys", "virustotal", "abuseipdb", "greynoise"} <= set(src)
    assert src["ip_api"]["available"] is False and "private range" in src["ip_api"]["error"]
    assert src["shodan_api"]["ports"] == [22] and src["shodan_api"]["vulns"] == ["CVE-2024-0001"]
    assert src["shodan_api"]["services"][0]["port"] == 22
    assert src["censys"]["ports"] == [443] and src["censys"]["asn"] == 64500
    assert src["virustotal"]["malicious"] == 3
    assert src["abuseipdb"]["abuse_confidence_score"] == 80
    assert src["greynoise"]["classification"] == "malicious"
    assert report["open_ports"] == [22, 80, 443]
    assert report["vulns"] == ["CVE-2024-0001"]
    assert report["hostnames"] == ["s1.contoh.id"]
    assert src["virustotal"]["hostnames"] == [{"type": "A", "value": "a.contoh.id"}]
    assert seen_headers["censys_auth"] == "Basic " + base64.b64encode(b"kid:ksec").decode("ascii")
    assert seen_headers["vt_key"] == "VKEY" and seen_headers["abuse_key"] == "AKEY" and seen_headers["gn_key"] == "GKEY"

    findings = intel.ip_findings(report, "t")
    names = [f.name for f in findings]
    assert len(findings) == 3
    assert any("CVE diketahui" in n for n in names)
    assert any("VirusTotal (3 engine)" in n for n in names)
    assert any("AbuseIPDB 80%" in n for n in names)
    assert all(f.module == "osint/intel/ip" for f in findings)


def test_intel_phone_dorks_and_document_metadata(tmp_path):
    from goodseye.modules.osint import intel

    parsed = intel.parse_phone("+6281234567890")
    assert parsed["valid"] is True and parsed["possible"] is True
    assert parsed["country"] == "ID" and parsed["line_type"] == "mobile"
    assert parsed["formats"]["e164"] == "+6281234567890"
    assert parsed["formats"]["national"] == "0812-3456-7890"
    assert parsed["carrier"] == "Telkomsel" and parsed["timezone"] == ["Asia/Jakarta"]
    assert intel.parse_phone("")["valid"] is False and intel.parse_phone("")["error"] == "nomor kosong"
    assert intel.parse_phone("abc")["valid"] is False and "error" in intel.parse_phone("abc")
    wrap = intel.run_phone_intel("+6281234567890")
    assert wrap["phone"]["valid"] is True
    pf = intel.phone_findings(wrap, "nomor")
    assert len(pf) == 1 and pf[0].module == "osint/intel/phone" and pf[0].severity == "info"
    assert "+6281234567890" in pf[0].name and pf[0].target == "nomor"
    assert intel.phone_findings({"phone": {"valid": False}}, "x") == []

    dorks = intel.dork_queries("contoh.id", limit=5)
    assert len(dorks) == 5
    d0 = dorks[0]
    assert d0["query"].startswith("site:contoh.id") and d0["url"].startswith("https://www.google.com/search?q=")
    assert d0["duckduckgo"].startswith("https://duckduckgo.com/?q=") and d0["bing"].startswith("https://www.bing.com/search?q=")
    assert len(intel.dork_queries("budi@contoh.id", target_type="email")) == 5
    assert any('"budi@contoh.id" site:github.com' == d["query"] for d in intel.dork_queries("budi@contoh.id", target_type="email"))
    org = intel.dork_queries("Acme Corp", target_type="org")
    assert len(org) == 5 and any("linkedin.com" in d["query"] for d in org)
    other = intel.dork_queries("kata kunci", target_type="lain")
    assert len(other) == 3 and all('"kata kunci"' in d["query"] for d in other)

    # PDF
    pdf = (
        b"%PDF-1.4\n/Author (Budi Santoso)\n/Creator (Writer)\n/Producer (LibreOffice)\n"
        b"/Title (Laporan Internal)\n/JavaScript (app.alert)\n%%EOF\n"
    )
    meta_pdf = intel.extract_document_metadata(pdf, "laporan.pdf")
    assert meta_pdf["format"] == "pdf"
    assert meta_pdf["metadata"]["Author"] == "Budi Santoso"
    assert meta_pdf["metadata"]["Creator"] == "Writer" and meta_pdf["metadata"]["Title"] == "Laporan Internal"
    assert meta_pdf["warnings"] and "PDF memuat penanda aktif/tertanam" in meta_pdf["warnings"][0]

    # DOCX (zip)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("word/document.xml", "<w:document/>")
        zf.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:cp="x" xmlns:dc="y" xmlns:dcterms="z">'
            "<dc:creator>Budi</dc:creator><cp:lastModifiedBy>Siti</cp:lastModifiedBy>"
            "<dc:title>Rahasia</dc:title><dcterms:created>2024-01-01T00:00:00Z</dcterms:created>"
            "</cp:coreProperties>",
        )
        zf.writestr(
            "docProps/app.xml",
            "<Properties><Application>Microsoft Word</Application><Company>PT Contoh</Company></Properties>",
        )
    meta_docx = intel.extract_document_metadata(buf.getvalue(), "dok.docx")
    assert meta_docx["format"] == "docx" and meta_docx["warnings"] == []
    assert meta_docx["metadata"]["creator"] == "Budi"
    assert meta_docx["metadata"]["lastModifiedBy"] == "Siti"
    assert meta_docx["metadata"]["title"] == "Rahasia"
    assert meta_docx["metadata"]["Application"] == "Microsoft Word"
    assert meta_docx["metadata"]["Company"] == "PT Contoh"
    buf_x = io.BytesIO()
    with zipfile.ZipFile(buf_x, "w") as zf:
        zf.writestr("xl/workbook.xml", "<workbook/>")
        zf.writestr(
            "docProps/core.xml",
            '<cp:coreProperties xmlns:cp="x" xmlns:dc="y"><dc:creator>Ana</dc:creator></cp:coreProperties>',
        )
    meta_xlsx = intel.extract_document_metadata(buf_x.getvalue(), "buku.xlsx")
    assert meta_xlsx["format"] == "xlsx" and meta_xlsx["metadata"]["creator"] == "Ana"

    # JPEG
    jpeg = b"\xff\xd8\xff\xe0" + b"\x00" * 8 + b"Artist\x00Photographer X\x00Copyright\x002026 X\x00"
    meta_jpg = intel.extract_document_metadata(jpeg, "foto.jpg")
    assert meta_jpg["format"] == "jpeg" and meta_jpg["warnings"] == []
    assert meta_jpg["metadata"]["Artist"].startswith("Photographer X")
    assert "2026 X" in meta_jpg["metadata"]["Copyright"]

    # tidak dikenal
    unk = intel.extract_document_metadata(b"halo dunia", "")
    assert unk == {"format": "unknown", "metadata": {}, "warnings": []}

    findings = intel.metadata_findings(
        {"file": "laporan.pdf", "metadata": {"Author": "Budi"}, "warnings": ["PDF memuat penanda aktif"]},
        "contoh.id",
    )
    assert [f.severity for f in findings] == ["low", "medium"]
    assert all(f.module == "osint/metadata" for f in findings)
    assert findings[0].cwe == "CWE-200" and "Budi" in findings[0].evidence
    assert intel.metadata_findings({"metadata": {}}, "x") == []


def test_intel_username_mocked(monkeypatch):
    from goodseye.modules.osint import intel

    real_sites = intel.load_sites()
    assert real_sites and all("name" in s and "url" in s for s in real_sites[:5])
    assert intel.valid_username("alice_01") is True and intel.valid_username("a.b-c") is True
    assert intel.valid_username("bad name") is False and intel.valid_username("a..b") is False
    assert intel.valid_username("") is False and intel.valid_username("x" * 65) is False

    sites = [
        {"name": "Alpha", "url": "https://alpha.test/u/{username}", "check": "status", "not_found": [404]},
        {"name": "Beta", "url": "https://beta.test/{username}", "check": "body_not", "not_found": ["not found"]},
        {"name": "Gamma", "url": "https://gamma.test/{username}", "check": "status", "not_found": [404]},
        {"name": "Disabled", "url": "https://disabled.test/{username}", "check": "disabled"},
        {"name": "Kosong", "url": "", "check": "status"},
    ]
    monkeypatch.setattr(intel, "load_sites", lambda: sites)

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "alpha.test":
            return httpx.Response(200, text="profile alice")
        if host == "beta.test":
            return httpx.Response(200, text="User not found")
        if host == "gamma.test":
            raise httpx.ConnectError("down", request=request)
        return httpx.Response(404)

    async def run():
        logs: list[str] = []
        client = _mk_client(handler)
        try:
            report = await intel.run_username_intel(client, "@alice", log=logs.append)
            subset = await intel.run_username_intel(client, "alice", sites=["beta", "Disabled"])
            with pytest.raises(ValueError):
                await intel.run_username_intel(client, "bad name")
            return report, subset, logs
        finally:
            await client.aclose()

    report, subset, logs = asyncio.run(run())
    assert report["username"] == "alice"
    assert [f["site"] for f in report["found"]] == ["Alpha"]
    assert report["found"][0]["url"] == "https://alpha.test/u/alice" and report["found"][0]["status"] == "found"
    by_site = {r["site"]: r for r in report["results"]}
    assert by_site["Alpha"]["found"] is True
    assert by_site["Beta"]["found"] is False and by_site["Beta"]["status"] == "not-found"
    assert by_site["Gamma"]["status"].startswith("error:") and by_site["Gamma"]["found"] is None
    assert by_site["Disabled"]["status"] == "skipped" and by_site["Kosong"]["status"] == "skipped"
    assert report["summary"] == {"checked": 5, "found": 1, "errors": 1}
    assert any("username 'alice': 1 profil ditemukan dari 5 situs dicek (1 error)" in line for line in logs)

    assert subset["summary"] == {"checked": 2, "found": 0, "errors": 0}
    assert {r["site"] for r in subset["results"]} == {"Beta", "Disabled"}

    findings = intel.username_findings(report, "alice")
    assert len(findings) == 1
    f = findings[0]
    assert f.module == "osint/intel/username" and f.severity == "info" and f.cwe == "CWE-200"
    assert "alice" in f.name and f.meta["profiles"] == [{"site": "Alpha", "url": "https://alpha.test/u/alice"}]
    assert intel.username_findings({"username": "x", "found": []}, "x") == []


# ===========================================================================
# Email & breach
# ===========================================================================
def _cf_encode(email: str, key: int = 0x42) -> str:
    return format(key, "02x") + "".join(format(ord(c) ^ key, "02x") for c in email)


def test_email_breach_pure_helpers():
    from goodseye.modules.osint import email_breach as eb

    text = (
        "Hubungi Budi@Contoh.id atau sales@contoh.id; noreply@contoh.id, "
        "x@contoh.id.png, orang@lain.id, sales@contoh.id, a@example.com"
    )
    assert eb.extract_emails(text, domain="contoh.id") == ["budi@contoh.id", "sales@contoh.id"]
    assert eb.extract_emails("info@contoh.id dan cs@sub.contoh.id") == ["info@contoh.id", "cs@sub.contoh.id"]
    assert eb.extract_emails("a@example.com b@example.org") == []
    assert eb.extract_emails("") == []

    cf = _cf_encode("cs@contoh.id")
    html = f'<a href="/cdn-cgi/l/email-protection#{cf}" data-cfemail="{cf}">Email</a>'
    assert eb.decode_cloudflare_emails(html) == ["cs@contoh.id"]
    assert eb.decode_cloudflare_emails("<p>tidak ada</p>") == []

    cands = eb.generate_candidates("Budi", "Santoso", "contoh.id")
    assert cands[0] == "budi.santoso@contoh.id"
    assert {"budisantoso@contoh.id", "bsantoso@contoh.id", "b-santoso@contoh.id", "santoso.budi@contoh.id", "bs@contoh.id"}.issubset(set(cands))
    assert all(c.endswith("@contoh.id") for c in cands) and len(cands) == len(set(cands)) == 15
    no_initials = eb.generate_candidates("Budi", "Santoso", "@Contoh.ID", include_initials=False)
    assert len(no_initials) == 12 and "bs@contoh.id" not in no_initials
    assert eb.generate_candidates("Budi", "", "contoh.id") == [
        "budi@contoh.id", "budi1@contoh.id", "budi.budi@contoh.id", "budi123@contoh.id",
    ]
    assert eb.generate_candidates("", "Santoso", "contoh.id") == []
    assert eb.generate_candidates("Budi", "Santoso", "") == []

    assert eb.valid_email_syntax("a@b.co") is True and eb.valid_email_syntax("a.b+c@sub.contoh.id") is True
    assert eb.valid_email_syntax("bukan-email") is False and eb.valid_email_syntax("a@b") is False
    assert eb.valid_email_syntax("") is False


def test_email_breach_findings():
    from goodseye.modules.osint import email_breach as eb

    report = {
        "emails": [
            {
                "email": "a@contoh.id",
                "breaches": [
                    {"name": "B1", "title": "Breach One", "data_classes": ["Passwords", "Email addresses"]},
                    {"name": "B2", "title": "Breach Two"},
                    {"name": "B3"},
                ],
                "breach_sources": [{"source": "hibp"}],
            },
            {
                "email": "b@contoh.id",
                "breaches": [{"database": "DbX"}],
                "breach_sources": [{"source": "dehashed"}],
                "gravatar": {"gravatar": True, "avatar_url": "https://g/av", "profile_url": "https://g/p"},
            },
            {"email": "c@contoh.id", "breaches": [], "gravatar": {"gravatar": False}},
        ]
    }
    findings = eb.email_findings(report, "contoh.id")
    assert [f.severity for f in findings] == ["high", "medium", "info"]
    assert all(f.module == "osint/email_breach" for f in findings)
    high, medium, info = findings
    assert high.confidence == "high" and high.cwe == "CWE-521" and high.cvss == 7.5
    assert "a@contoh.id" in high.name and "Breach One" in high.evidence and "hibp" in high.evidence
    assert "Passwords" in high.evidence and high.meta == {"email": "a@contoh.id", "breaches": 3}
    assert medium.confidence == "medium" and "b@contoh.id" in medium.name and "DbX" in medium.evidence
    assert info.name == "Gravatar publik terdeteksi: b@contoh.id" and "https://g/av" in info.evidence
    assert eb.email_findings({"emails": []}, "x") == []


def test_email_breach_adapters_mocked(monkeypatch):
    from goodseye.modules.osint import email_breach as eb

    password = "Password123!"
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    pwned_paths: list[str] = []
    hibp_seen: list[tuple] = []
    gravatar_md5 = hashlib.md5(b"found@contoh.id").hexdigest()
    dehashed_seen: list[str] = []

    keys = {
        "dehashed_api_key": "dkey",
        "dehashed_email": "user@contoh.id",
        "hibp_api_key": "",
    }
    monkeypatch.setattr(eb, "integration", lambda name: keys.get(name, ""))

    def handler(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        if host == "api.pwnedpasswords.com":
            pwned_paths.append(path)
            if path == f"/range/{prefix}":
                assert password not in str(request.url)  # password utuh tidak pernah dikirim
                return httpx.Response(200, text=f"{'0' * 35}:3\n{suffix}:42\n")
            return httpx.Response(200, text=f"{'0' * 35}:0\n")
        if host == "haveibeenpwned.com":
            hibp_seen.append((request.headers.get("hibp-api-key"), path, request.url.params.get("truncateResponse")))
            if path.endswith("/a@contoh.id"):
                return httpx.Response(200, json=[{
                    "Name": "Adobe", "Title": "Adobe", "BreachDate": "2013-10-04",
                    "PwnCount": 152445165, "DataClasses": ["Email addresses", "Passwords"],
                }])
            if path.endswith("/b@contoh.id"):
                return httpx.Response(404, text="")
            if path.endswith("/c@contoh.id"):
                return httpx.Response(401, text="")
            return httpx.Response(429, text="")
        if host == "api.dehashed.com":
            dehashed_seen.append(request.headers.get("authorization", ""))
            return httpx.Response(200, json={"entries": [{
                "database_name": "BreachDB", "email": "a@contoh.id", "password": "super-secret",
                "hashed_password": "hashval", "name": "Budi", "username": "budi", "phone": "0812",
            }]})
        if host == "www.gravatar.com":
            assert request.url.params.get("d") == "404"
            if path == f"/avatar/{gravatar_md5}":
                return httpx.Response(200, content=b"jpg", headers={"content-type": "image/jpeg"})
            return httpx.Response(404, text="")
        return httpx.Response(404)

    async def run():
        client = _mk_client(handler)
        try:
            hit = await eb.pwned_password_count(password, client)
            assert hit == {"checked": True, "pwned": True, "count": 42, "source": "pwnedpasswords"}
            assert pwned_paths[0] == f"/range/{prefix}"
            miss = await eb.pwned_password_count("password-lain", client)
            assert miss["checked"] is True and miss["pwned"] is False and miss["count"] == 0

            # HIBP tanpa key → unchecked dengan catatan
            nokey = await eb.hibp_email_breaches("a@contoh.id", client)
            assert nokey["checked"] is False and nokey["breaches"] == [] and "HIBP API key" in nokey["note"]
            # dehashed tanpa key → unchecked
            keys["dehashed_api_key"] = ""
            dehashed_nokey = await eb.dehashed_lookup("a@contoh.id", client)
            keys["dehashed_api_key"] = "dkey"
            assert dehashed_nokey == {
                "email": "a@contoh.id", "checked": False, "entries": [],
                "note": "Dehashed belum dikonfigurasi",
            }

            hit_hibp = await eb.hibp_email_breaches("a@contoh.id", client, api_key="k")
            assert hit_hibp["checked"] is True and hit_hibp["source"] == "hibp"
            assert hit_hibp["breaches"] == [{
                "name": "Adobe", "title": "Adobe", "date": "2013-10-04",
                "pwn_count": 152445165, "data_classes": ["Email addresses", "Passwords"],
            }]
            assert ("k", "/api/v3/breachedaccount/a@contoh.id", "false") in hibp_seen

            not_found = await eb.hibp_email_breaches("b@contoh.id", client, api_key="k")
            assert not_found["checked"] is True and not_found["breaches"] == []
            badkey = await eb.hibp_email_breaches("c@contoh.id", client, api_key="k")
            assert badkey["checked"] is False and badkey["note"] == "HIBP API key tidak valid"
            limited = await eb.hibp_email_breaches("d@contoh.id", client, api_key="k")
            assert limited["checked"] is False and limited["note"] == "HIBP HTTP 429"

            dehashed = await eb.dehashed_lookup("a@contoh.id", client)
            assert dehashed["checked"] is True and dehashed["source"] == "dehashed"
            entry = dehashed["entries"][0]
            assert entry["database"] == "BreachDB" and entry["email"] == "a@contoh.id"
            assert entry["password_masked"] == "•••" and entry["hashed_password_masked"] == "•••"
            assert entry["fields"] == ["name", "username", "phone"]
            assert "super-secret" not in json.dumps(dehashed) and "hashval" not in json.dumps(dehashed)
            assert dehashed_seen[0] == "Basic " + base64.b64encode(b"user@contoh.id:dkey").decode("ascii")

            grav = await eb.gravatar_check("Found@Contoh.id", client)
            assert grav["gravatar"] is True and gravatar_md5 in grav["avatar_url"]
            assert grav["profile_url"] == f"https://gravatar.com/{gravatar_md5}"
            grav_missing = await eb.gravatar_check("missing@contoh.id", client)
            assert grav_missing["gravatar"] is False
        finally:
            await client.aclose()

    asyncio.run(run())

    # Error jaringan / HTTP pada Pwned Passwords
    def bad(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="down")

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ditolak", request=request)

    async def run_errors():
        c1 = _mk_client(bad)
        c2 = _mk_client(boom)
        try:
            r1 = await eb.pwned_password_count("x", c1)
            r2 = await eb.pwned_password_count("x", c2)
        finally:
            await c1.aclose()
            await c2.aclose()
        return r1, r2

    r1, r2 = asyncio.run(run_errors())
    assert r1["checked"] is False and r1["error"] == "HTTP 503"
    assert r2["checked"] is False and "ditolak" in r2["error"]


def test_email_discovery_mocked():
    from goodseye.modules.osint import email_breach as eb

    cf = _cf_encode("sales@contoh.id", key=0xA5)
    home_html = (
        '<html><body>Kontak: cs@contoh.id '
        f'<a href="/cdn-cgi/l/email-protection#{cf}" data-cfemail="{cf}">Email</a>'
        '<a href="mailto:noreply@contoh.id">noreply</a>'
        '<img src="x@contoh.id.png">'
        '<script src="/assets/app.js"></script></body></html>'
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "contoh.id" and request.url.path == "/":
            return httpx.Response(200, text=home_html, headers={"content-type": "text/html; charset=utf-8"})
        if request.url.host == "contoh.id" and request.url.path == "/assets/app.js":
            return httpx.Response(200, text='const support = "support@contoh.id";', headers={"content-type": "application/javascript"})
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    async def run():
        logs: list[str] = []
        client = _mk_client(handler, domains=["contoh.id"])
        try:
            return await eb.discover_emails(
                client, "https://contoh.id", paths=["", "contact", "about", "team"], log=logs.append
            ), logs
        finally:
            await client.aclose()

    discovered, logs = asyncio.run(run())
    by_email = {item["email"]: item for item in discovered}
    assert set(by_email) == {"cs@contoh.id", "sales@contoh.id", "support@contoh.id"}
    assert by_email["cs@contoh.id"]["sources"] == ["https://contoh.id/"]
    assert by_email["sales@contoh.id"]["sources"] == ["https://contoh.id/"]
    assert by_email["support@contoh.id"]["sources"] == ["https://contoh.id/assets/app.js"]
    assert all(item["domain"] == "contoh.id" for item in discovered)
    assert any("email discovery: 3 email dari 4 halaman" in line for line in logs)


# ===========================================================================
# Portscan
# ===========================================================================
def test_portscan_parse_ports_and_services():
    from goodseye.modules.network import portscan

    top = portscan.top1000_ports()
    assert len(top) == 1000 and top[0] == 80 and all(isinstance(p, int) for p in top)
    assert portscan.service_name(80) == "http" and portscan.service_name(443) == "https" and portscan.service_name(22) == "ssh"
    assert portscan.service_name(64999) == "unknown"

    assert portscan.parse_ports("80,443") == [80, 443]
    assert portscan.parse_ports("443, 80, 80") == [80, 443]
    assert portscan.parse_ports("8000-8002") == [8000, 8001, 8002]
    assert portscan.parse_ports("22,80,8000-8001") == [22, 80, 8000, 8001]
    assert portscan.parse_ports("90-80") == list(range(80, 91))
    assert portscan.parse_ports([443, 80, "x", 70000, 0, "22"]) == [22, 80, 443]
    assert portscan.parse_ports("") == top and portscan.parse_ports(None) == top
    assert portscan.parse_ports("top-1000") == top
    assert portscan.parse_ports("top100") == top[:100] and portscan.parse_ports("top-100") == top[:100]
    assert len(portscan.parse_ports("full")) == 65535 and portscan.parse_ports("full")[:3] == [1, 2, 3]
    assert portscan.parse_ports("1-65535")[:2] == [1, 2]
    web = portscan.parse_ports("web")
    assert {80, 443, 8080, 8443}.issubset(set(web)) and web == sorted(web)
    assert portscan.parse_ports("0,65536,abc,80") == [80]
    assert portscan.parse_ports("abc") == []


# ===========================================================================
# Webscan: crawler
# ===========================================================================
def test_webscan_crawler_helpers_and_parse_page():
    from goodseye.modules.webscan import crawler

    assert crawler.normalize_url("/about", "https://contoh.id/") == "https://contoh.id/about"
    assert crawler.normalize_url("https://CONTOH.id/a#frag") == "https://contoh.id/a"
    assert crawler.normalize_url("https://contoh.id/a?x=1") == "https://contoh.id/a?x=1"
    assert crawler.normalize_url("mailto:a@b.id", "https://contoh.id/") is None
    assert crawler.normalize_url("#top", "https://contoh.id/") is None
    assert crawler.normalize_url("javascript:void(0)", "https://contoh.id/") is None
    assert crawler.normalize_url("ftp://contoh.id/x") is None and crawler.normalize_url("") is None
    assert crawler.has_skip_extension("https://contoh.id/style.css") is True
    assert crawler.has_skip_extension("https://contoh.id/logo.png") is True
    assert crawler.has_skip_extension("https://contoh.id/index.php") is False
    assert crawler.same_host("https://contoh.id/x", "CONTOH.id") is True
    assert crawler.same_host("https://sub.contoh.id/x", "contoh.id") is False
    assert crawler.extract_title("<html><head><title>  Halo   Dunia </title></head></html>") == "Halo Dunia"
    assert crawler.extract_title("<html></html>") == ""

    eps = crawler.extract_js_endpoints('const a = "/api/v1/users"; fetch("/graphql"); "/admin/panel"; "/bukan";')
    assert "/api/v1/users" in eps and "/graphql" in eps and "/admin/panel" in eps
    assert "/bukan" not in eps and len(eps) == len(set(eps))

    html = (
        '<html><head><title>Halaman Uji</title>'
        '<base href="https://site.test/app/">'
        '<meta http-equiv="refresh" content="0; url=/refresh"></head>'
        '<body><a href="about">About</a><a href="?page=2">Page 2</a>'
        '<a href="mailto:x@site.test">Mail</a><a href="#top">Top</a>'
        '<img src="/img/logo.png">'
        '<script src="main.js"></script>'
        '<script>const x = 1234567890123456789012345; fetch("/api/v1/users");</script>'
        '<form action="login" method="post"><input name="username" value="budi">'
        '<input type="password" name="password"><select name="role"><option value="a">A</option></select>'
        '<textarea name="bio"></textarea><button name="go">Go</button></form>'
        '</body></html>'
    )
    parsed = crawler.parse_page(html, "https://site.test/")
    assert parsed["title"] == "Halaman Uji"
    assert "https://site.test/app/about" in parsed["links"]
    assert "https://site.test/app/?page=2" in parsed["links"]
    assert "https://site.test/refresh" in parsed["links"]
    assert not any(link.startswith("mailto:") for link in parsed["links"])
    assert parsed["scripts"] == ["https://site.test/app/main.js"]
    assert len(parsed["inline_js"]) == 1 and "/api/v1/users" in parsed["inline_js"][0]
    assert "/api/v1/users" in parsed["js_endpoints"]
    assert len(parsed["forms"]) == 1
    form = parsed["forms"][0]
    assert form["action"] == "https://site.test/app/login" and form["method"] == "POST"
    assert [i["name"] for i in form["inputs"]] == ["username", "password", "role", "bio", "go"]
    inp = {i["name"]: i for i in form["inputs"]}
    assert inp["username"] == {"name": "username", "type": "input", "value": "budi"}
    assert inp["password"]["type"] == "password" and inp["bio"]["type"] == "textarea"
    assert inp["go"]["type"] == "button"
    assert {"username", "password", "role", "bio", "go", "page"}.issubset(set(parsed["params"]))
    assert parsed["params"] == sorted(parsed["params"])


def test_webscan_crawl_bfs_mocked():
    from goodseye.modules.webscan import crawler

    page_html = {
        "/": (
            '<html><head><title>Beranda</title></head><body>'
            '<a href="/about">About</a><a href="/static/logo.png">Logo</a>'
            '<a href="https://other.test/x">Ext</a><script src="/app.js"></script>'
            '<form action="/search" method="get"><input name="q" type="search"></form></body></html>'
        ),
        "/about": '<html><head><title>Tentang</title></head><body><a href="/deep">Deep</a><a href="/">Home</a></body></html>',
        "/deep": '<html><head><title>Dalam</title></head><body><a href="/deeper">Deeper</a></body></html>',
    }
    fetched: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        fetched.append(path)
        if request.url.host == "site.test" and path in page_html:
            return httpx.Response(200, text=page_html[path], headers={"content-type": "text/html; charset=utf-8"})
        return httpx.Response(404, text="<html><title>404</title></html>", headers={"content-type": "text/html"})

    async def run():
        seen_pages: list[dict] = []
        logs: list[str] = []
        client = _mk_client(handler, domains=["site.test"])
        try:
            report = await crawler.crawl(
                client, "https://site.test", max_pages=10, max_depth=2,
                log=logs.append, on_page=seen_pages.append,
            )
        finally:
            await client.aclose()
        return report, logs, seen_pages

    report, logs, seen_pages = asyncio.run(run())
    assert report["start"] == "https://site.test/" and report["host"] == "site.test"
    # /search berasal dari atribut action form (GET) yang juga dikunjungi crawler
    assert [p["url"] for p in report["pages"]] == [
        "https://site.test/", "https://site.test/about",
        "https://site.test/search", "https://site.test/deep",
    ]
    assert [p["title"] for p in report["pages"]] == ["Beranda", "Tentang", "404", "Dalam"]
    assert [p["depth"] for p in report["pages"]] == [0, 1, 1, 2]
    assert [p["status"] for p in report["pages"]] == [200, 200, 404, 200]
    assert all(p["content_type"] == "text/html" and p["length"] > 0 for p in report["pages"])
    assert len(seen_pages) == 4
    # max_depth=2: /deeper tidak pernah diambil
    assert "/deeper" not in fetched and fetched == ["/", "/about", "/search", "/deep"]
    assert report["scripts"] == ["https://site.test/app.js"]
    assert "https://site.test/static/logo.png" in report["urls"] and "https://site.test/app.js" in report["urls"]
    assert not any("other.test" in u for u in report["urls"])
    assert len(report["forms"]) == 1
    assert report["forms"][0]["action"] == "https://site.test/search" and report["forms"][0]["method"] == "GET"
    assert report["params"] == ["q"]
    assert isinstance(report["techs"], list) and report["js_inline"] == []
    http_assets = [a for a in report["assets"] if a["kind"] == "http"]
    js_assets = [a for a in report["assets"] if a["kind"] == "js"]
    assert len(http_assets) == 4 and all(a["meta"]["status"] for a in http_assets) and all(a["meta"]["hash"] for a in http_assets)
    assert js_assets == [{"kind": "js", "value": "https://site.test/app.js", "meta": {}}]
    assert any("crawl selesai: 4 halaman, 1 form, 1 parameter, 1 script" in line for line in logs)
    assert any("crawl [1/10]" in line for line in logs)

    # URL tidak valid
    async def run_invalid():
        client = _mk_client(handler, domains=["site.test"])
        try:
            with pytest.raises(ValueError):
                await crawler.crawl(client, "ftp://site.test")
        finally:
            await client.aclose()

    asyncio.run(run_invalid())

    # kegagalan jaringan tidak membuat crawl crash
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ditolak", request=request)

    async def run_fail():
        logs2: list[str] = []
        client = _mk_client(boom, domains=["site.test"])
        try:
            rep = await crawler.crawl(client, "https://site.test", log=logs2.append)
        finally:
            await client.aclose()
        return rep, logs2

    rep_fail, logs_fail = asyncio.run(run_fail())
    assert rep_fail["pages"] == [] and any("crawl gagal" in line for line in logs_fail)


# ===========================================================================
# Webscan: content discovery
# ===========================================================================
def test_content_discovery_build_paths_and_extensions(monkeypatch):
    from goodseye.modules.webscan import content_discovery as cd

    exts = cd.extensions_for([{"tags": ["php", "laravel"]}])
    assert exts[:3] == ["php", "phps", "bak"] and "env" in exts and "log" in exts and "tar.gz" in exts
    assert len(exts) == len(set(exts))
    assert cd.extensions_for([{"tags": ["go"]}]) == [] and cd.extensions_for(None) == []

    words = ["/admin", "admin", "# komentar", "index", "config.{ext}", "env.%EXT%", "  /api  extra", ""]
    paths = cd.build_paths(words, ["php", "bak"])
    assert paths[:4] == ["/admin", "/admin.php", "/admin.bak", "/index"]
    assert "/index.php" in paths and "/index.bak" in paths
    assert "/config.php" in paths and "/config.bak" in paths
    assert "/env.php" in paths and "/env.bak" in paths
    assert "/api" in paths and "/api.php" in paths and "/api.bak" in paths
    assert len(paths) == len(set(paths)) and all(p.startswith("/") for p in paths)
    assert cd.build_paths(["config.{ext}"], []) == ["/config.bak"]
    # placeholder ganda {{ext}} tidak boleh menyisakan kurung kurawal
    assert cd.build_paths(["{{ext}}"], []) == ["/bak"]
    assert cd.build_paths(["x{{ext}}"], []) == ["/xbak"]
    assert cd.build_paths(["%EXT%"], []) == ["/bak"] and cd.build_paths(["FEXT"], []) == ["/bak"]
    assert cd.build_paths(["{ext}"], []) == ["/bak"]
    # allow_extensions=False → ekstensi otomatis tidak ditambahkan
    assert cd.build_paths(["admin"], ["php"], allow_extensions=False) == ["/admin"]
    # maksimal 4 ekstensi per kata
    many = cd.build_paths(["index"], ["php", "bak", "old", "swp", "txt", "zip"])
    assert many == ["/index", "/index.php", "/index.bak", "/index.old", "/index.swp"]
    # path dengan titik di segmen terakhir tidak diekspansi
    assert cd.build_paths(["robots.txt"], ["php"]) == ["/robots.txt"]
    assert cd.build_paths(["folder/"], ["php"]) == ["/folder/"]


def test_content_discovery_mocked(monkeypatch):
    from goodseye.modules.webscan import content_discovery as cd

    words = ["admin", ".env", "secret", "redirect", "missing", "config"]
    monkeypatch.setattr(cd.wordlist, "load_many", lambda files, limit=None: list(words))

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/admin":
            return httpx.Response(
                200,
                text="<html><head><title>Admin</title></head><body>area admin</body></html>",
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if path == "/.env":
            return httpx.Response(200, text="APP_KEY=base64:rahasia\nDB_PASSWORD=rahasia\n", headers={"content-type": "text/plain"})
        if path == "/secret":
            return httpx.Response(403, text="forbidden", headers={"content-type": "text/plain"})
        if path == "/redirect":
            return httpx.Response(302, headers={"Location": "/login"})
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    async def run():
        found_cb: list[dict] = []
        logs: list[str] = []
        client = _mk_client(handler, domains=["app.test"])
        try:
            report = await cd.discover_content(
                client, "https://app.test", wordlists=["paths-common.txt"], techs=[],
                on_found=found_cb.append, log=logs.append,
            )
        finally:
            await client.aclose()
        return report, logs, found_cb

    report, logs, found_cb = asyncio.run(run())
    assert report["base"] == "https://app.test" and report["tested"] == 6
    assert report["wordlists"] == ["paths-common.txt"] and report["extensions"] == []
    assert report["baseline"]["soft_404"] is False and len(report["baseline"]["samples"]) == 2
    assert all(s["status"] == 404 for s in report["baseline"]["samples"])
    by_path = {f["path"]: f for f in report["found"]}
    assert set(by_path) == {"/admin", "/.env", "/secret", "/redirect"}
    admin = by_path["/admin"]
    assert admin["status"] == 200 and admin["title"] == "Admin" and admin["content_type"] == "text/html"
    assert admin["redirect"] == "" and admin["parent"] == "" and admin["url"] == "https://app.test/admin"
    env = by_path["/.env"]
    assert env["status"] == 200 and env["content_type"] == "text/plain" and env["title"] == ""
    assert by_path["/secret"]["status"] == 403
    assert by_path["/redirect"]["status"] == 302 and by_path["/redirect"]["redirect"] == "/login"
    assert len(report["assets"]) == 4 and all(a["kind"] == "http" and a["value"] for a in report["assets"])
    assert len(found_cb) == 4
    assert any("[2xx] /admin" in line for line in logs) and any("content discovery selesai: 6 request, 4 path ditemukan" in line for line in logs)

    findings = cd.content_discovery_findings(report, "app.test")
    assert len(findings) == 1
    f = findings[0]
    assert f.target == "app.test" and f.module == "webscan/content-discovery"
    assert f.severity == "high" and f.confidence == "high" and f.cwe == "CWE-538" and f.cvss == 7.5
    assert "/.env" in f.name and "https://app.test/.env" in f.evidence
    assert "DB_PASSWORD" not in f.evidence  # isi file tidak pernah dimasukkan ke evidence

    # cabang finding lain: 206 → confidence medium/cvss 5.3; zip → severity medium
    extra = cd.content_discovery_findings({"found": [
        {"path": "/.env", "url": "https://app.test/.env", "status": 206, "length": 5, "content_type": "text/plain", "title": ""},
        {"path": "/site.zip", "url": "https://app.test/site.zip", "status": 200, "length": 9, "content_type": "application/zip", "title": ""},
        {"path": "/admin", "url": "https://app.test/admin", "status": 403, "length": 9, "content_type": "text/html", "title": ""},
    ]}, "t")
    assert [(x.severity, x.confidence, x.cvss) for x in extra] == [("high", "medium", 5.3), ("medium", "high", 7.5)]
    assert cd.content_discovery_findings({"found": []}, "t") == []


def test_content_discovery_soft_404_filter(monkeypatch):
    from goodseye.modules.webscan import content_discovery as cd

    words = ["admin", "apapun", "lain"]
    monkeypatch.setattr(cd.wordlist, "load_many", lambda files, limit=None: list(words))
    soft_body = "<html><head><title>404</title></head><body>Halaman tidak ditemukan</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/admin":
            return httpx.Response(
                200,
                text="<html><head><title>Panel Admin</title></head><body>Halaman administration yang asli dan panjang</body></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(200, text=soft_body, headers={"content-type": "text/html"})

    async def run():
        client = _mk_client(handler, domains=["soft.test"])
        try:
            return await cd.discover_content(client, "https://soft.test", wordlists=["paths-common.txt"], techs=[])
        finally:
            await client.aclose()

    report = asyncio.run(run())
    assert report["baseline"]["soft_404"] is True
    assert report["tested"] == 3
    assert [f["path"] for f in report["found"]] == ["/admin"]
    assert report["found"][0]["title"] == "Panel Admin"


# ===========================================================================
# Webscan: JavaScript analysis
# ===========================================================================
MAP_BODY = json.dumps(
    {
        "version": 3,
        "sources": ["webpack:///src/main.js", "webpack:///src/secret.js"],
        "sourcesContent": ["console.log('app');", "const k = 'abc';"],
        "names": ["main"],
        "file": "app.js",
    }
)
JS_BODY = (
    f'const token = "{FAKE_GHP}";\n'
    'fetch("/api/v1/users");\n'
    'const gql = "/graphql";\n'
    'const api = "https://api.site.test/v2/items";\n'
    "//# sourceMappingURL=app.js.map\n"
)


def test_js_analysis_pure_helpers():
    from goodseye.modules.webscan import js_analysis as js

    html = (
        '<script src="/app.js"></script><script src="https://cdn.other/x.js"></script>'
        '<script>inline()</script><script src="/app.js"></script>'
    )
    assert js.extract_script_urls(html, "https://site.test/") == [
        "https://site.test/app.js", "https://cdn.other/x.js",
    ]
    assert js.extract_script_urls("", "https://site.test/") == []

    assert js.find_sourcemap_url("code\n//# sourceMappingURL=app.js.map\n", "https://site.test/static/app.js") == "https://site.test/static/app.js.map"
    assert js.find_sourcemap_url("/*# sourceMappingURL=maps/app.css.map */", "https://site.test/static/app.css") == "https://site.test/static/maps/app.css.map"
    assert js.find_sourcemap_url("//# sourceMappingURL=data:application/json;base64,AAAA", "https://site.test/a.js") is None
    assert js.find_sourcemap_url("tanpa map", "https://site.test/a.js") is None
    assert js.find_sourcemap_url("//@ sourceMappingURL=http://cdn.test/a.map", "https://site.test/a.js") == "http://cdn.test/a.map"

    parsed = js.parse_sourcemap(MAP_BODY)
    assert parsed["valid"] is True and parsed["version"] == 3 and parsed["file"] == "app.js"
    assert parsed["sources"] == ["webpack:///src/main.js", "webpack:///src/secret.js"]
    assert parsed["sources_count"] == 2 and parsed["has_sources_content"] is True and parsed["sources_content_count"] == 2
    assert parsed["names_count"] == 1
    assert js.parse_sourcemap("bukan json") == {"valid": False}
    assert js.parse_sourcemap("[1,2]") == {"valid": False}

    endpoints = js.extract_endpoints_from_js(JS_BODY)
    assert "/api/v1/users" in endpoints and "/graphql" in endpoints
    assert "https://api.site.test/v2/items" in endpoints
    assert len(endpoints) == len(set(endpoints))

    analysis = js.analyze_js_text(JS_BODY, "https://site.test/static/app.js")
    assert analysis["sourcemap_url"] == "https://site.test/static/app.js.map"
    assert "/api/v1/users" in analysis["endpoints"] and "/graphql" in analysis["graphql_hints"]
    assert len(analysis["secrets"]) == 1
    sec = analysis["secrets"][0]
    assert sec["secret_type"] == "github_token" and sec["masked"].startswith("ghp_")
    assert FAKE_GHP not in json.dumps(analysis)
    assert js.analyze_js_text("", "https://site.test/x.js")["secrets"] == []


def test_js_analysis_mocked():
    from goodseye.modules.webscan import js_analysis as js

    map_requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "site.test" and path == "/":
            return httpx.Response(
                200,
                text='<html><head><title>S</title></head><body><script src="/static/app.js"></script></body></html>',
                headers={"content-type": "text/html"},
            )
        if host == "site.test" and path == "/static/app.js":
            return httpx.Response(200, text=JS_BODY, headers={"content-type": "application/javascript"})
        if host == "site.test" and path == "/static/app.js.map":
            map_requests.append(path)
            return httpx.Response(200, text=MAP_BODY, headers={"content-type": "application/json"})
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    async def run():
        logs: list[str] = []
        client = _mk_client(handler, domains=["site.test"])
        try:
            report = await js.analyze_js(client, base_url="https://site.test/", max_files=5, log=logs.append)
            report_no_map = await js.analyze_js(
                client, js_urls=["https://site.test/static/app.js"], scan_maps=False,
                page_url="https://site.test/static/app.js",
            )
        finally:
            await client.aclose()
        return report, report_no_map, logs

    report, report_no_map, logs = asyncio.run(run())
    assert len(report["files"]) == 1
    f = report["files"][0]
    assert f["url"] == "https://site.test/static/app.js" and f["final_url"] == "https://site.test/static/app.js"
    assert f["status"] == 200 and f["content_type"] == "application/javascript" and f["length"] == len(JS_BODY.encode("utf-8"))
    assert "/api/v1/users" in f["endpoints"] and "/graphql" in f["graphql_hints"]
    assert len(f["secrets"]) == 1 and f["secrets"][0]["secret_type"] == "github_token"
    sm = f["sourcemap"]
    assert sm["url"] == "https://site.test/static/app.js.map" and sm["status"] == 200 and sm["exposed"] is True
    assert sm["sources_count"] == 2 and sm["has_sources_content"] is True and sm["valid"] is True
    assert len(report["sourcemaps"]) == 1
    assert report["sourcemaps"][0]["js_url"] == "https://site.test/static/app.js"
    assert report["sourcemaps"][0]["exposed"] is True
    assert len(report["secrets"]) == 1 and report["secrets"][0]["masked"].startswith("ghp_")
    assert "/api/v1/users" in report["endpoints"] and "/graphql" in report["endpoints"]
    assert any(a["kind"] == "js" and a["value"] == "https://site.test/static/app.js" for a in report["assets"])
    assert any(a["kind"] == "endpoint" and a["value"] == "/api/v1/users" for a in report["assets"])
    assert report["budget_hit"] is False
    assert FAKE_GHP not in json.dumps(report)
    assert any("js_analysis selesai: 1 file" in line and "1 source map terekspos" in line for line in logs)
    assert any("source map TEREKSPOS" in line for line in logs)

    # scan_maps=False tidak mengambil .map
    assert map_requests == ["/static/app.js.map"]
    assert len(report_no_map["files"]) == 1 and report_no_map["files"][0]["sourcemap"] is None
    assert report_no_map["sourcemaps"] == [] and len(report_no_map["secrets"]) == 1

    findings = js.js_findings(report, "site.test")
    assert len(findings) == 2
    secret_f = next(x for x in findings if "github_token" in json.dumps(x.to_dict()))
    map_f = next(x for x in findings if "Source map" in x.name)
    assert secret_f.module == "webscan/js" and secret_f.severity == "high"
    assert FAKE_GHP not in secret_f.evidence
    assert map_f.module == "webscan/js" and map_f.severity == "medium" and map_f.cwe == "CWE-540" and map_f.cvss == 5.3
    assert map_f.target == "site.test" and "https://site.test/static/app.js.map" in map_f.evidence
    assert map_f.meta == {
        "js_url": "https://site.test/static/app.js", "map_url": "https://site.test/static/app.js.map",
        "sources_count": 2, "sources_content": True,
    }
    low = js.js_findings({"secrets": [], "sourcemaps": [{
        "js_url": "j", "url": "m", "status": 200, "sources_count": 1, "has_sources_content": False, "sources": ["a"],
    }]}, "t")
    assert len(low) == 1 and low[0].severity == "low" and low[0].cvss == 3.7
    assert js.js_findings({"secrets": [], "sourcemaps": []}, "t") == []


# ===========================================================================
# Webscan: GraphQL
# ===========================================================================
def _gql_schema_payload() -> dict:
    return {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "subscriptionType": None,
                "directives": [{"name": "include"}, {"name": "skip"}],
                "types": [
                    {
                        "kind": "OBJECT", "name": "Query", "description": "Root",
                        "fields": [
                            {
                                "name": "user", "description": "Ambil user",
                                "args": [{
                                    "name": "id",
                                    "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID"}},
                                    "defaultValue": None,
                                }],
                                "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                            },
                            {
                                "name": "health", "description": "",
                                "args": [],
                                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                            },
                            {
                                "name": "node", "description": "relay node", "args": [],
                                "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                            },
                        ],
                    },
                    {
                        "kind": "OBJECT", "name": "Mutation", "fields": [{
                            "name": "deleteUser",
                            "args": [{"name": "id", "type": {
                                "kind": "NON_NULL", "name": None,
                                "ofType": {"kind": "SCALAR", "name": "ID"},
                            }}],
                            "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
                        }],
                    },
                    {
                        "kind": "OBJECT", "name": "User", "fields": [
                            {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                            {"name": "email", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                        ],
                    },
                    {"kind": "ENUM", "name": "Role", "enumValues": [{"name": "ADMIN"}, {"name": "USER"}]},
                    {"kind": "INPUT_OBJECT", "name": "UserFilter", "inputFields": [
                        {"name": "q", "type": {"kind": "SCALAR", "name": "String", "ofType": None}},
                    ]},
                    {"kind": "OBJECT", "name": "__Schema", "fields": [{"name": "types", "args": [], "type": {"kind": "SCALAR", "name": "String"}}]},
                ],
            }
        }
    }


def _gql_payload(request: httpx.Request) -> dict:
    try:
        return json.loads(request.content.decode("utf-8"))
    except Exception:
        return {}


def test_graphql_introspect_schema_sdl_and_benign_queries():
    from goodseye.modules.webscan import graphql as gq

    schema = _gql_schema_payload()

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/schema":
            return httpx.Response(200, json=schema)
        if path == "/disabled":
            return httpx.Response(200, json={"errors": [{"message": "introspection disabled"}]})
        if path == "/empty":
            return httpx.Response(200, json={"data": {}})
        if path == "/html":
            return httpx.Response(200, text="<html>GraphiQL</html>", headers={"content-type": "text/html"})
        if path == "/boom":
            raise httpx.ConnectError("ditolak", request=request)
        return httpx.Response(404)

    async def run():
        client = _mk_client(handler, domains=["intro.test"])
        try:
            ok = await gq.introspect(client, "https://intro.test/schema")
            disabled = await gq.introspect(client, "https://intro.test/disabled")
            empty = await gq.introspect(client, "https://intro.test/empty")
            html = await gq.introspect(client, "https://intro.test/html")
            boom = await gq.introspect(client, "https://intro.test/boom")
        finally:
            await client.aclose()
        return ok, disabled, empty, html, boom

    ok, disabled, empty, html, boom = asyncio.run(run())
    assert ok["enabled"] is True and ok["query_type"] == "Query" and ok["mutation_type"] == "Mutation"
    assert ok["subscription_type"] is None and ok["directives"] == ["include", "skip"]
    assert [q["name"] for q in ok["queries"]] == ["user", "health", "node"]
    assert ok["queries"][0]["required_args"] == ["id"] and ok["queries"][0]["type"] == "User"
    assert ok["queries"][0]["args"][0]["type"] == "ID!" and ok["queries"][0]["args"][0]["required"] is True
    assert ok["queries"][1]["required_args"] == [] and ok["queries"][1]["type"] == "String"
    assert [m["name"] for m in ok["mutations"]] == ["deleteUser"]
    names = [t["name"] for t in ok["types"]]
    assert names == ["Query", "Mutation", "User", "Role", "UserFilter"]
    assert "__Schema" not in names and ok["raw"]["queryType"] == {"name": "Query"}
    assert disabled["enabled"] is False and disabled["errors"] == ["introspection disabled"]
    assert "tidak mengembalikan __schema" in disabled.get("note", "")
    assert empty["enabled"] is False and "tidak mengembalikan __schema" in empty.get("note", "")
    assert html["enabled"] is False and "bukan JSON" in html.get("note", "")
    assert boom["enabled"] is False and "ditolak" in boom.get("error", "") and boom["raw"] is None

    sdl = gq.schema_to_sdl(ok)
    assert "type Query {" in sdl and "user(id: ID!): User" in sdl and "health: String" in sdl
    assert "type Mutation {" in sdl and "deleteUser(id: ID!): Boolean" in sdl
    assert "enum Role { ADMIN USER }" in sdl
    assert "input UserFilter {" in sdl and "q: String" in sdl
    assert "type User {" in sdl and "__Schema" not in sdl
    assert gq.schema_to_sdl({"enabled": False}) == ""

    benign = gq.generate_benign_queries(ok)
    assert benign[0] == {"query": "{__typename}", "label": "typename", "kind": "query"}
    assert [b["label"] for b in benign] == ["typename", "query:health", "mutation:typename"]
    # field dengan argumen wajib (user) dan field relay (node) dilewati
    assert all("user" not in b["query"] and "node" not in b["query"] for b in benign)
    assert len(gq.generate_benign_queries(ok, max_queries=2)) == 2
    assert gq.generate_benign_queries({"enabled": False}) == [{"query": "{__typename}", "label": "typename", "kind": "query"}]


def test_graphql_detect_and_run_mocked():
    from goodseye.modules.webscan import graphql as gq

    schema = _gql_schema_payload()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.path
        if host == "get.test" and path == "/gql":
            if request.method == "POST":
                return httpx.Response(405, text="Method Not Allowed", headers={"content-type": "text/plain"})
            if request.url.params.get("query"):
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
        if host == "site.test" and path == "/graphql" and request.method == "POST":
            q = _gql_payload(request).get("query", "")
            if "__schema" in q:
                calls.append("introspect")
                return httpx.Response(200, json=schema)
            if "__typename" in q:
                calls.append("typename")
                if q.lstrip().startswith("mutation"):
                    return httpx.Response(200, json={"data": {"__typename": "Mutation"}})
                return httpx.Response(200, json={"data": {"__typename": "Query"}})
            if "health" in q:
                calls.append("health")
                return httpx.Response(200, json={"data": {"health": "ok"}})
        return httpx.Response(404, text="not found", headers={"content-type": "text/html"})

    async def run():
        logs: list[str] = []
        client = _mk_client(handler, domains=["site.test", "get.test"])
        try:
            post_det = await gq.detect_graphql_endpoint(client, "https://site.test/graphql")
            rest_det = await gq.detect_graphql_endpoint(client, "https://site.test/rest")
            get_det = await gq.detect_graphql_endpoint(client, "https://get.test/gql")
            report = await gq.run_graphql(
                client, "https://site.test", endpoints=["/graphql"], fuzz=True, max_queries=5, log=logs.append
            )
        finally:
            await client.aclose()
        return post_det, rest_det, get_det, report, logs

    post_det, rest_det, get_det, report, logs = asyncio.run(run())
    assert post_det["is_graphql"] is True and post_det["mode"] == "POST" and post_det["status"] == 200
    assert post_det["typename"] == "Query"
    assert rest_det["is_graphql"] is False and rest_det["status"] == 404
    assert get_det["is_graphql"] is True and get_det["mode"] == "GET" and get_det["typename"] == "Query"

    assert report["base"] == "https://site.test/" and report["candidates"] == ["https://site.test/graphql"]
    assert len(report["endpoints"]) == 1
    ep = report["endpoints"][0]
    assert ep["url"] == "https://site.test/graphql" and ep["endpoint_kind"] == "api"
    assert ep["detection"]["is_graphql"] is True
    assert ep["introspection"]["enabled"] is True and "raw" not in ep["introspection"]
    assert ep["introspection"]["query_type"] == "Query" and len(ep["introspection"]["queries"]) == 3
    assert "type Query {" in ep["sdl"] and "deleteUser" in ep["sdl"]
    assert report["assets"] == [{
        "kind": "endpoint", "value": "https://site.test/graphql",
        "meta": {"source": "graphql", "introspection": True, "queries": 3, "mutations": 1},
    }]
    assert len(report["fuzz_results"]) == 1
    fz = report["fuzz_results"][0]
    assert fz["endpoint"] == "https://site.test/graphql" and fz["rate_limited"] is False
    assert [q["label"] for q in fz["queries"]] == ["typename", "query:health", "mutation:typename"]
    assert all(q["ok"] is True and q["status"] == 200 and q["errors"] == [] for q in fz["queries"])
    assert '"health": "ok"' in fz["queries"][1]["data_excerpt"]
    assert all(isinstance(q["duration_ms"], int) for q in fz["queries"])
    assert "introspect" in calls and "typename" in calls and "health" in calls
    assert any("GraphQL endpoint: https://site.test/graphql — introspection AKTIF" in line for line in logs)
    assert any("graphql fuzz https://site.test/graphql: 3 query dikirim, 3 sukses" in line for line in logs)

    findings = gq.graphql_findings(report, "site.test")
    assert len(findings) == 1
    f = findings[0]
    assert f.target == "site.test" and f.module == "webscan/graphql" and f.severity == "low"
    assert f.cwe == "CWE-200" and f.cvss == 5.3 and "introspection aktif" in f.name
    assert "Query (3)" in f.evidence and "Mutation (1)" in f.evidence and "Total tipe: 5" in f.evidence
    assert f.meta == {"endpoint": "https://site.test/graphql", "queries": 3, "mutations": 1}

    info = gq.graphql_findings({"endpoints": [{
        "url": "https://x.test/graphql", "detection": {"mode": "POST"},
        "introspection": {"enabled": False, "note": "dimatikan", "errors": []},
    }]}, "x.test")
    assert len(info) == 1 and info[0].severity == "info" and info[0].name == "Endpoint GraphQL terdeteksi"
    assert "dimatikan" in info[0].evidence and gq.graphql_findings({}, "x") == []


def test_graphql_fuzz_rate_limit_and_errors():
    from goodseye.modules.webscan import graphql as gq

    def limited(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"errors": [{"message": "rate limited"}]})

    def with_errors(request: httpx.Request) -> httpx.Response:
        q = _gql_payload(request).get("query", "")
        if "health" in q:
            return httpx.Response(200, json={"errors": [{"message": "Field error"}]})
        if q.lstrip().startswith("mutation"):
            return httpx.Response(200, json={"data": {"__typename": "Mutation"}})
        return httpx.Response(200, json={"data": {"__typename": "Query"}})

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ditolak", request=request)

    async def run():
        c1 = _mk_client(limited, domains=["rl.test"])
        c2 = _mk_client(with_errors, domains=["err.test"])
        c3 = _mk_client(boom, domains=["boom.test"])
        try:
            r1 = await gq.fuzz_graphql(c1, "https://rl.test/graphql", None, max_queries=5)
            r2 = await gq.fuzz_graphql(c2, "https://err.test/graphql", _gql_schema_payload()["data"]["__schema"] and {"enabled": True, "queries": [{"name": "health", "required_args": []}], "mutation_type": "Mutation"}, max_queries=5)
            r3 = await gq.fuzz_graphql(c3, "https://boom.test/graphql", None, max_queries=5)
        finally:
            await c1.aclose()
            await c2.aclose()
            await c3.aclose()
        return r1, r2, r3

    r1, r2, r3 = asyncio.run(run())
    assert r1["rate_limited"] is True and len(r1["queries"]) == 1
    assert r1["queries"][0]["status"] == 429 and r1["queries"][0]["ok"] is False
    assert r2["rate_limited"] is False
    by_label = {q["label"]: q for q in r2["queries"]}
    assert by_label["typename"]["ok"] is True and by_label["typename"]["status"] == 200
    assert by_label["query:health"]["ok"] is False and by_label["query:health"]["errors"] == ["Field error"]
    assert by_label["mutation:typename"]["ok"] is True
    assert r3["queries"][0]["ok"] is False and r3["queries"][0]["status"] == 0 and "ditolak" in r3["queries"][0]["error"]


# ===========================================================================
# Webscan: vhost
# ===========================================================================
def test_vhost_discovery_mocked():
    from goodseye.modules.webscan import vhost

    default_body = "<html><head><title>Default Site</title></head><body>default page</body></html>"
    admin_body = "<html><head><title>Admin Panel</title></head><body>area admin internal</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        host = (request.headers.get("host") or "").lower()
        if host == "admin.contoh.id":
            return httpx.Response(200, text=admin_body, headers={"content-type": "text/html"})
        if host == "api.contoh.id":
            return httpx.Response(401, text="unauthorized", headers={"content-type": "text/plain"})
        if host == "redirect.contoh.id":
            return httpx.Response(302, text="", headers={"Location": "https://contoh.id/"})
        # host acak, host asli, dan kandidat lain → halaman default yang sama
        return httpx.Response(200, text=default_body, headers={"content-type": "text/html"})

    async def run():
        logs: list[str] = []
        client = _mk_client(handler, domains=["contoh.id"])
        try:
            report = await vhost.discover_vhosts(
                client, "https://contoh.id",
                words=["admin", "api", "redirect", "same", "missing"], concurrency=4, log=logs.append,
            )
            ip_report = await vhost.discover_vhosts(client, "https://192.168.1.10", words=["admin"])
            with pytest.raises(ValueError):
                await vhost.discover_vhosts(client, "ftp://contoh.id", words=["admin"])
        finally:
            await client.aclose()
        return report, ip_report, logs

    report, ip_report, logs = asyncio.run(run())
    assert report["base"] == "https://contoh.id/" and report["domain"] == "contoh.id" and report["root_domain"] == "contoh.id"
    assert report["tested"] == 5
    found = {item["host"]: item for item in report["found"]}
    assert set(found) == {"admin.contoh.id", "api.contoh.id", "redirect.contoh.id"}
    admin = found["admin.contoh.id"]
    assert admin["subdomain"] == "admin" and admin["url"] == "https://contoh.id/"
    assert admin["status"] == 200 and admin["title"] == "Admin Panel" and admin["length"] == len(admin_body.encode("utf-8"))
    assert found["api.contoh.id"]["status"] == 401 and found["api.contoh.id"]["title"] == ""
    assert found["redirect.contoh.id"]["status"] == 302 and found["redirect.contoh.id"]["location"] == "https://contoh.id/"
    baseline = report["baseline"]
    assert baseline["status"] == 200 and baseline["length"] == len(default_body.encode("utf-8"))
    assert baseline["random_host"].startswith("gseye-") and baseline["random_host"].endswith(".contoh.id")
    assert baseline["original"]["status"] == 200 and baseline["original"]["hash"] == baseline["hash"]
    assert len(report["assets"]) == 3 and all(a["kind"] == "vhost" for a in report["assets"])
    assert any("vhost ditemukan: admin.contoh.id" in line for line in logs)
    assert any("vhost selesai: 5 kandidat diuji, 3 vhost berbeda dari baseline" in line for line in logs)

    assert ip_report["tested"] == 0 and ip_report["found"] == [] and "domain" in ip_report["note"]
    assert ip_report["domain"] == "192.168.1.10"

    findings = vhost.vhost_findings(report, "contoh.id")
    assert len(findings) == 3
    by_host = {f.meta["host"]: f for f in findings}
    assert by_host["admin.contoh.id"].severity == "medium" and by_host["admin.contoh.id"].cvss == 5.3
    assert "Virtual host terdeteksi: admin.contoh.id (HTTP 200)" == by_host["admin.contoh.id"].name
    assert by_host["api.contoh.id"].severity == "medium"
    assert by_host["redirect.contoh.id"].severity == "low" and by_host["redirect.contoh.id"].cvss == 3.7
    assert all(f.module == "webscan/vhost" and f.cwe == "CWE-200" and f.target == "contoh.id" for f in findings)
    assert "Baseline Host acak: HTTP 200" in by_host["admin.contoh.id"].evidence
    assert vhost.vhost_findings({"found": [{"host": "x", "status": 500}]}, "t") == []


# ===========================================================================
# Recon (pure helpers + takeover terintegrasi)
# ===========================================================================
def test_recon_wayback_and_takeover_helpers():
    from goodseye.modules.recon import takeover, wayback

    rows = [
        ["original"],
        ["https://contoh.id/a"],
        ["https://sub.contoh.id/b"],
        ["https://lain.id/c"],
        ["https://contoh.id/a"],
    ]
    assert wayback.parse_wayback_json(rows, "contoh.id") == ["https://contoh.id/a", "https://sub.contoh.id/b"]
    assert wayback.parse_wayback_json(rows, "contoh.id", limit=1) == ["https://contoh.id/a"]
    assert wayback.parse_wayback_json(rows) == ["https://contoh.id/a", "https://sub.contoh.id/b", "https://lain.id/c"]
    assert wayback.parse_wayback_json([["original"]], "contoh.id") == []
    assert wayback.parse_wayback_json("bukan list", "contoh.id") == []
    assert wayback.parse_wayback_json(["https://contoh.id/x", "https://contoh.id/x"], "contoh.id") == ["https://contoh.id/x"]

    urls = [
        "https://contoh.id/a", "https://contoh.id/logo.png", "https://contoh.id/doc.pdf",
        "https://contoh.id/style.css", "https://sub.contoh.id/b", "https://lain.id/c",
        "bukan-url", "https://contoh.id/a",
    ]
    assert wayback.filter_interesting_urls(urls, "contoh.id") == [
        "https://contoh.id/a", "https://contoh.id/style.css", "https://sub.contoh.id/b",
    ]
    assert wayback.filter_interesting_urls(urls, "contoh.id", limit=1) == ["https://contoh.id/a"]
    assert wayback.filter_interesting_urls(urls) == [
        "https://contoh.id/a", "https://contoh.id/style.css", "https://sub.contoh.id/b", "https://lain.id/c",
    ]

    # takeover: fingerprint CNAME & body
    hits = takeover.match_cname(["dns.contoh.id", "bucket.s3.amazonaws.com"])
    assert [fp["provider"] for fp in hits] == ["AWS S3"]
    assert takeover.match_cname(["dns.contoh.id"]) == []
    assert takeover.match_cname(["old.herokuapp.com", "x.github.io"])
    fp = takeover.body_fingerprint("<h1>NoSuchBucket</h1>")
    assert fp is not None and fp["provider"] == "AWS S3" and fp["severity"] == "high"
    assert takeover.body_fingerprint("No such app", provider="Heroku")["provider"] == "Heroku"
    assert takeover.body_fingerprint("No such app", provider="GitHub Pages") is None
    assert takeover.body_fingerprint("There isn't a GitHub Pages site here")["provider"] == "GitHub Pages"
    assert takeover.body_fingerprint("halaman normal") is None and takeover.body_fingerprint("") is None


def test_recon_takeover_check_mocked():
    from goodseye.modules.recon import takeover

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "old.contoh.id":
            return httpx.Response(
                404,
                text="<html><body>There isn't a GitHub Pages site here</body></html>",
                headers={"content-type": "text/html"},
            )
        return httpx.Response(404, text="not found")

    async def run():
        logs: list[str] = []
        client = _mk_client(handler, domains=["old.contoh.id"])
        try:
            finding, asset = await takeover.check_takeover("old.contoh.id", ["old.github.io"], client, log=logs.append)
            clean = await takeover.check_takeover("clean.contoh.id", ["clean.contoh.id"], client)
        finally:
            await client.aclose()
        return finding, asset, clean, logs

    finding, asset, clean, logs = asyncio.run(run())
    assert finding is not None
    assert finding.module == "recon/takeover" and finding.severity == "high" and finding.confidence == "high"
    assert finding.cwe == "CWE-16" and finding.cvss == 8.1 and finding.target == "old.contoh.id"
    assert finding.name == "Potensi Subdomain Takeover (GitHub Pages)"
    assert "Body fingerprint cocok: ya" in finding.evidence and "old.github.io" in finding.evidence
    assert asset == {
        "kind": "subdomain", "value": "old.contoh.id",
        "meta": {"cname": ["old.github.io"], "provider": "GitHub Pages", "takeover_candidate": True},
    }
    assert clean == (None, None)
    assert any("kandidat takeover old.contoh.id → GitHub Pages" in line for line in logs)


def test_recon_robots_sitemap_subdomain_rdap_and_dns():
    from goodseye.modules.recon import dns as rdns, subdomain, wayback, whois

    robots = (
        "User-agent: *\n"
        "Disallow: /admin\n"
        "Allow: /public\n"
        "Disallow: /\n"
        "Disallow: *\n"
        "Disallow: /private # komentar\n"
        "Sitemap: https://contoh.id/sitemap.xml\n"
        "Sitemap: https://contoh.id/sitemap2.xml\n"
        "Allow: https://contoh.id/cdn\n"
        "Disallow:\n"
        "Disallow: /admin\n"
    )
    parsed = wayback.parse_robots(robots, "https://contoh.id")
    assert parsed["paths"] == [
        "https://contoh.id/admin", "https://contoh.id/public",
        "https://contoh.id/private", "https://contoh.id/cdn",
    ]
    assert parsed["sitemaps"] == ["https://contoh.id/sitemap.xml", "https://contoh.id/sitemap2.xml"]
    assert wayback.parse_robots("", "https://contoh.id") == {"paths": [], "sitemaps": []}

    urlset = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<url><loc>https://contoh.id/a</loc></url><url><loc>https://contoh.id/b</loc></url></urlset>"
    )
    assert wayback.parse_sitemap(urlset) == (["https://contoh.id/a", "https://contoh.id/b"], [])
    index = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
        "<sitemap><loc>https://contoh.id/sm1.xml</loc></sitemap>"
        "<sitemap><loc>https://contoh.id/sm2.xml</loc></sitemap></sitemapindex>"
    )
    assert wayback.parse_sitemap(index) == ([], ["https://contoh.id/sm1.xml", "https://contoh.id/sm2.xml"])
    # XML rusak → fallback regex
    assert wayback.parse_sitemap("<urlset><url><loc>https://contoh.id/x</loc></url>") == (["https://contoh.id/x"], [])
    assert wayback.parse_sitemap("") == ([], [])

    crt = subdomain.parse_crt_sh(
        [
            {"name_value": "*.contoh.id\nwww.contoh.id\ncontoh.id", "common_name": "contoh.id"},
            {"name_value": "api.contoh.id\nAPI.contoh.id"},
            {"name_value": "evil-lain.id"},
            "bad",
        ],
        "contoh.id",
    )
    assert crt == ["api.contoh.id", "www.contoh.id"]
    assert subdomain.parse_crt_sh("bukan list", "contoh.id") == []
    assert subdomain.parse_otx(
        {"passive_dns": [{"hostname": "mail.contoh.id"}, {"hostname": "CONTOH.ID"}, {"hostname": "x.lain.id"}]},
        "contoh.id",
    ) == ["mail.contoh.id"]
    assert subdomain.parse_otx([], "contoh.id") == [] and subdomain.parse_otx({}, "contoh.id") == []
    assert subdomain.parse_hackertarget(
        "a.contoh.id,1.2.3.4\ncontoh.id,1.2.3.4\nb.contoh.id,5.6.7.8\ninvalid host,x\n",
        "contoh.id",
    ) == ["a.contoh.id", "b.contoh.id"]

    rdap_data = {
        "ldhName": "CONTOH.ID",
        "handle": "D123",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-01-02T00:00:00Z"},
        ],
        "entities": [
            {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Bukan Registrar"]]]},
            {
                "roles": ["registrar"],
                "handle": "REG-1",
                "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "PT Registrar Contoh"]]],
            },
        ],
        "nameservers": [{"ldhName": "NS1.CONTOH.ID"}, {"ldhName": "ns2.contoh.id"}],
    }
    res = whois.parse_rdap(rdap_data, "contoh.id")
    assert res["target"] == "contoh.id" and res["handle"] == "D123" and res["name"] == "CONTOH.ID"
    assert res["status"] == ["client transfer prohibited"]
    assert res["registrar"] == "PT Registrar Contoh"
    assert res["nameservers"] == ["ns1.contoh.id", "ns2.contoh.id"]
    assert res["registration"] == "2015-01-01T00:00:00Z"
    assert res["expiration"] == "2027-01-01T00:00:00Z"
    assert res["last_changed"] == "2026-01-02T00:00:00Z"
    assert res["events"]["registration"] == "2015-01-01T00:00:00Z"
    fallback = whois.parse_rdap({"entities": [{"roles": ["registrar"], "handle": "REG-HANDLE"}]}, "x.id")
    assert fallback["registrar"] == "REG-HANDLE" and fallback["events"] == {}
    assert fallback["registration"] == "" and fallback["nameservers"] == [] and fallback["target"] == "x.id"
    assert whois._vcard_fn({"vcardArray": ["vcard", [["fn", {}, "text", "Nama"]]]}) == "Nama"
    assert whois._vcard_fn({}) == ""

    assert rdns.extract_ips({"A": ["1.2.3.4", "5.6.7.8"], "AAAA": ["2001:db8::1", "1.2.3.4"], "MX": ["10 mx.test"]}) == [
        "1.2.3.4", "5.6.7.8", "2001:db8::1",
    ]
    assert rdns.extract_ips({}) == [] and rdns.extract_ips({"MX": ["10 mx.test"]}) == []
