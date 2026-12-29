"""Cloud bucket enumeration read-only: S3, GCS, Azure Blob, DigitalOcean Spaces, Backblaze B2, Cloudflare R2.

Default read-only. Write-permission test hanya jika ``allow_write=True`` (opt-in)
dengan objek uji acak yang langsung dihapus.
"""
from __future__ import annotations

import asyncio
import re
import secrets
from typing import Any, Callable

from ...core import wordlist
from ...core.findings import Finding
from ...core.http import HttpClient

AWS_REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1", "ap-northeast-1", "sa-east-1"]
DO_REGIONS = ["nyc3", "sfo3", "ams3", "sgp1", "fra1", "blr1", "syd1", "lon1", "tor1"]
B2_REGIONS = ["us-west-004", "us-west-002", "us-east-005", "eu-central-003", "us-east-001"]
PROVIDERS = ("aws", "gcs", "azure", "digitalocean", "backblaze", "r2")
_BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$")


class _DummyResponse:
    def __init__(self, status_code: int = 404, text: str = "", headers: dict | None = None):
        self.status_code = status_code
        self.text = text
        self.content = text.encode("utf-8", "replace")
        self.headers = headers or {}

    def json(self):
        import json

        return json.loads(self.text)


def generate_bucket_names(name: str, *, permute: bool = True, extra_words: list[str] | None = None) -> list[str]:
    """Variasi nama bucket dari kata kunci + wordlist buckets.txt."""
    base = re.sub(r"[^a-z0-9\-]", "-", (name or "").lower()).strip("-")
    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        v = value.lower().strip("-.")
        if 3 <= len(v) <= 63 and _BUCKET_RE.match(v) and v not in seen:
            seen.add(v)
            out.append(v)

    add(base)
    if permute:
        words = extra_words if extra_words is not None else wordlist.load_lines("buckets.txt", limit=80)
        for w in words:
            w = w.strip().lower()
            if not w:
                continue
            if w.startswith("%s") or "%s" in w:
                add(w.replace("%s", base))
            else:
                add(f"{base}-{w}")
                add(f"{w}-{base}")
    return out


def _xml_status(text: str) -> str:
    m = re.search(r"<Code>([^<]+)</Code>", text or "")
    return m.group(1) if m else ""


def _xml_keys(text: str, limit: int = 10) -> list[str]:
    return re.findall(r"<Key>([^<]{1,200})</Key>", text or "")[:limit]


def _xml_count(text: str) -> int | None:
    m = re.search(r"<KeyCount>(\d+)</KeyCount>", text or "")
    if m:
        return int(m.group(1))
    keys = re.findall(r"<Key>", text or "")
    return len(keys) if keys else None


def _parse_aws(resp, *, style: str = "virtual") -> dict[str, Any]:
    status = resp.status_code
    text = resp.text if isinstance(resp.text, str) else ""
    code = _xml_status(text)
    headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
    result: dict[str, Any] = {"http_status": status, "xml_code": code, "region": headers.get("x-amz-bucket-region", "")}
    if status == 200 and ("<ListBucketResult" in text or "ListBucketResult" in text[:400]):
        result.update({"exists": True, "public": True, "listable": True, "objects": _xml_keys(text), "object_count": _xml_count(text), "status": "public-list"})
    elif status == 200:
        result.update({"exists": True, "public": True, "listable": False, "status": "public-other"})
    elif status == 403 and code in ("AccessDenied", "AllAccessDisabled", "AccountProblem"):
        result.update({"exists": True, "public": False, "status": "exists-private" if code != "AllAccessDisabled" else "disabled"})
    elif status == 301 and result["region"]:
        result.update({"exists": True, "public": False, "status": "exists-region-redirect"})
    elif status == 404 or code in ("NoSuchBucket", "NoSuchKey"):
        result.update({"exists": False, "public": False, "status": "not-found"})
    elif status == 400 and code == "InvalidBucketName":
        result.update({"exists": False, "public": False, "status": "invalid-name"})
    else:
        result.update({"exists": None, "public": False, "status": f"http-{status}"})
    return result


class BucketChecker:
    def __init__(
        self,
        client: HttpClient,
        *,
        allow_write: bool = False,
        azure_account: str | None = None,
        r2_account: str | None = None,
        b2_region: str | None = None,
        do_region: str | None = None,
    ):
        self.client = client
        self.allow_write = allow_write
        self.azure_account = azure_account
        self.r2_account = r2_account
        self.b2_region = b2_region or B2_REGIONS[0]
        self.do_region = do_region or DO_REGIONS[0]

    async def _get(self, url: str, **kwargs):
        try:
            return await self.client.get(url, allow_out_of_scope=True, follow_redirects=False, **kwargs)
        except Exception:
            return None

    # ------------------------------------------------------------------
    async def check_aws(self, bucket: str, *, deep: bool = False) -> dict[str, Any]:
        url = f"https://{bucket}.s3.amazonaws.com/?list-type=2&max-keys=10"
        resp = await self._get(url, timeout=12.0)
        base = {"provider": "aws", "bucket": bucket, "url": f"https://{bucket}.s3.amazonaws.com/"}
        if resp is None:
            return {**base, "exists": None, "public": False, "status": "unreachable"}
        info = _parse_aws(resp)
        if info["status"] == "exists-region-redirect" and info.get("region"):
            region = info["region"]
            info2 = _parse_aws(await self._get(f"https://{bucket}.s3.{region}.amazonaws.com/?list-type=2&max-keys=10", timeout=12.0) or _DummyResponse())
            if info2.get("exists"):
                info = {**info, **info2, "region": region}
        # fallback path-style bila virtual-host gagal
        if info.get("exists") is None:
            alt = await self._get(f"https://s3.amazonaws.com/{bucket}/?list-type=2&max-keys=10", timeout=12.0)
            if alt is not None:
                info = _parse_aws(alt)
                base["url"] = f"https://s3.amazonaws.com/{bucket}/"
        info = {**base, **info}
        if deep and info.get("exists"):
            host = info["url"].rstrip("/")
            info["permissions"] = await self._aws_permissions(host, bucket)
            info["public"] = bool(info.get("public") or info["permissions"].get("public-read-acl") or info["permissions"].get("public-policy"))
        if self.allow_write and info.get("exists"):
            info["write_test"] = await self._write_test(info["url"].rstrip("/") + f"/goodseye-proof-{secrets.token_hex(4)}.txt")
        return info

    async def _aws_permissions(self, host: str, bucket: str) -> dict[str, Any]:
        perms: dict[str, Any] = {}
        acl = await self._get(f"{host}/?acl", timeout=10.0)
        if acl is not None and acl.status_code == 200:
            m = re.search(r"<URI>([^<]+)</URI>", acl.text or "", flags=re.I)
            perms["acl_readable"] = True
            perms["public-read-acl"] = bool(m and "AllUsers" in m.group(1))
        else:
            perms["acl_readable"] = False
        pol = await self._get(f"{host}/?policy", timeout=10.0)
        if pol is not None and pol.status_code == 200:
            perms["policy_readable"] = True
            # Normalisasi spasi agar variasi format JSON policy tetap terdeteksi.
            compact = re.sub(r"\s+", "", pol.text or "")
            perms["public-policy"] = any(
                needle in compact
                for needle in ('"Principal":"*"', '"Principal":{"AWS":"*"}', '"Principal":{"AWS":["*"]}')
            )
        else:
            perms["policy_readable"] = False
        tag = await self._get(f"{host}/?tagging", timeout=10.0)
        perms["tagging_readable"] = bool(tag is not None and tag.status_code == 200)
        return perms

    async def _write_test(self, url: str) -> dict[str, Any]:
        """Uji tulis opt-in: PUT objek kecil lalu DELETE. Tidak pernah menimpa objek lain."""
        body = b"goodseye write-permission test\n"
        try:
            put = await self.client.request(
                "PUT", url, content=body, timeout=12.0, allow_out_of_scope=True, retry_on_block=False,
            )
        except Exception as exc:
            return {"tested": True, "writable": False, "detail": str(exc)[:200]}
        if 200 <= put.status_code < 300:
            try:
                await self.client.request(
                    "DELETE", url, timeout=12.0, allow_out_of_scope=True, retry_on_block=False,
                )
            except Exception:
                pass
            return {"tested": True, "writable": True, "detail": f"PUT {put.status_code}, objek uji dihapus"}
        return {"tested": True, "writable": False, "detail": f"PUT {put.status_code}"}

    # ------------------------------------------------------------------
    async def check_gcs(self, bucket: str, *, deep: bool = False) -> dict[str, Any]:
        base = {"provider": "gcs", "bucket": bucket, "url": f"https://storage.googleapis.com/{bucket}/"}
        resp = await self._get(f"https://storage.googleapis.com/storage/v1/b/{bucket}/o?maxResults=10", timeout=12.0)
        info: dict[str, Any] = {"exists": None, "public": False, "status": "unreachable"}
        if resp is not None:
            try:
                data = resp.json()
            except Exception:
                data = {}
            if resp.status_code == 200 and isinstance(data, dict):
                items = [o.get("name") for o in (data.get("items") or []) if isinstance(o, dict)]
                info = {"exists": True, "public": True, "listable": True, "objects": items, "object_count": len(items), "status": "public-list", "http_status": 200}
            elif resp.status_code == 401:
                info = {"exists": True, "public": False, "status": "exists-private", "http_status": 401}
            elif resp.status_code == 403:
                code = ""
                try:
                    code = str((resp.json().get("error") or {}).get("message") or "")
                except Exception:
                    pass
                info = {"exists": True, "public": False, "status": "exists-private", "http_status": 403, "detail": code[:120]}
            elif resp.status_code == 404:
                info = {"exists": False, "public": False, "status": "not-found", "http_status": 404}
            else:
                info = {"exists": None, "public": False, "status": f"http-{resp.status_code}", "http_status": resp.status_code}
        xml = await self._get(base["url"] + "?max-keys=10", timeout=12.0)
        if xml is not None and xml.status_code == 200 and "<ListBucketResult" in (xml.text or ""):
            info.update({"exists": True, "public": True, "listable": True, "objects": _xml_keys(xml.text), "object_count": _xml_count(xml.text), "status": "public-list", "http_status": 200})
        elif xml is not None and xml.status_code == 404 and info.get("exists") is None:
            info.update({"exists": False, "status": "not-found"})
        result = {**base, **info}
        if self.allow_write and result.get("exists"):
            result["write_test"] = await self._write_test(base["url"] + f"goodseye-proof-{secrets.token_hex(4)}.txt")
        return result

    # ------------------------------------------------------------------
    async def check_azure(self, container: str, *, account: str | None = None, deep: bool = False) -> dict[str, Any]:
        account = account or self.azure_account
        if not account:
            return {"provider": "azure", "bucket": container, "exists": None, "public": False, "status": "butuh --account (nama storage account Azure)"}
        url = f"https://{account}.blob.core.windows.net/{container}?restype=container&comp=list&maxresults=10"
        base = {"provider": "azure", "bucket": container, "account": account, "url": f"https://{account}.blob.core.windows.net/{container}"}
        resp = await self._get(url, timeout=12.0)
        if resp is None:
            return {**base, "exists": None, "public": False, "status": "unreachable"}
        text = resp.text or ""
        code = _xml_status(text)
        if resp.status_code == 200 and "<EnumerationResults" in text:
            info = {"exists": True, "public": True, "listable": True, "objects": re.findall(r"<Name>([^<]{1,200})</Name>", text)[:10], "object_count": len(re.findall(r"<Blob>", text)), "status": "public-list", "http_status": 200}
        elif resp.status_code == 404 and code == "ContainerNotFound":
            info = {"exists": False, "public": False, "status": "not-found", "http_status": 404}
        elif resp.status_code == 404 and code == "InvalidUri":
            info = {"exists": None, "public": False, "status": "account-not-found", "http_status": 404}
        elif resp.status_code == 403:
            info = {"exists": True, "public": False, "status": "exists-private", "http_status": 403, "xml_code": code}
        elif resp.status_code == 409:
            info = {"exists": True, "public": False, "status": "exists-private", "http_status": 409}
        else:
            info = {"exists": None, "public": False, "status": f"http-{resp.status_code}", "xml_code": code}
        # akses anonim ke blob container tanpa list
        if info.get("status") == "exists-private" or info.get("exists") is None:
            probe = await self._get(f"https://{account}.blob.core.windows.net/{container}?restype=container", timeout=10.0)
            if probe is not None and probe.status_code == 200:
                info.update({"exists": True, "public": True, "status": "container-public-no-list"})
        return {**base, **info}

    # ------------------------------------------------------------------
    async def check_digitalocean(self, bucket: str, *, region: str | None = None, deep: bool = False) -> dict[str, Any]:
        region = region or self.do_region
        base = {"provider": "digitalocean", "bucket": bucket, "region": region, "url": f"https://{bucket}.{region}.digitaloceanspaces.com/"}
        resp = await self._get(base["url"] + "?list-type=2&max-keys=10", timeout=12.0)
        if resp is None:
            return {**base, "exists": None, "public": False, "status": "unreachable"}
        info = _parse_aws(resp)
        if info.get("exists") is None and region == self.do_region:
            for alt in DO_REGIONS:
                if alt == region:
                    continue
                r2 = await self._get(f"https://{bucket}.{alt}.digitaloceanspaces.com/?list-type=2&max-keys=10", timeout=8.0)
                if r2 is not None:
                    i2 = _parse_aws(r2)
                    if i2.get("exists"):
                        return {"provider": "digitalocean", "bucket": bucket, "region": alt, "url": f"https://{bucket}.{alt}.digitaloceanspaces.com/", **i2}
        return {**base, **info}

    async def check_backblaze(self, bucket: str, *, region: str | None = None, deep: bool = False) -> dict[str, Any]:
        region = region or self.b2_region
        base = {"provider": "backblaze", "bucket": bucket, "region": region, "url": f"https://{bucket}.s3.{region}.backblazeb2.com/"}
        resp = await self._get(base["url"] + "?list-type=2&max-keys=10", timeout=12.0)
        if resp is None:
            return {**base, "exists": None, "public": False, "status": "unreachable"}
        info = _parse_aws(resp)
        if info.get("exists") is None and region == self.b2_region:
            for alt in B2_REGIONS:
                if alt == region:
                    continue
                r2 = await self._get(f"https://{bucket}.s3.{alt}.backblazeb2.com/?list-type=2&max-keys=10", timeout=8.0)
                if r2 is not None:
                    i2 = _parse_aws(r2)
                    if i2.get("exists"):
                        return {"provider": "backblaze", "bucket": bucket, "region": alt, "url": f"https://{bucket}.s3.{alt}.backblazeb2.com/", **i2}
        return {**base, **info}

    async def check_r2(self, bucket: str, *, deep: bool = False) -> dict[str, Any]:
        account = self.r2_account
        if not account:
            return {"provider": "r2", "bucket": bucket, "exists": None, "public": False, "status": "butuh --account (Cloudflare account id)"}
        base = {"provider": "r2", "bucket": bucket, "url": f"https://{bucket}.{account}.r2.cloudflarestorage.com/"}
        resp = await self._get(base["url"] + "?list-type=2&max-keys=10", timeout=12.0)
        if resp is None:
            return {**base, "exists": None, "public": False, "status": "unreachable"}
        return {**base, **_parse_aws(resp)}

    async def check(self, provider: str, bucket: str, **kwargs: Any) -> dict[str, Any]:
        fn = {
            "aws": self.check_aws, "gcs": self.check_gcs, "azure": self.check_azure,
            "digitalocean": self.check_digitalocean, "backblaze": self.check_backblaze, "r2": self.check_r2,
        }.get(provider)
        if not fn:
            return {"provider": provider, "bucket": bucket, "exists": None, "public": False, "status": f"provider tidak dikenal: {provider}"}
        return await fn(bucket, **kwargs)


async def enumerate_buckets(
    names: list[str],
    client: HttpClient,
    *,
    providers: list[str] | None = None,
    permute: bool = True,
    deep: bool = True,
    allow_write: bool = False,
    account: str | None = None,
    concurrency: int = 6,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Enumerasi bucket untuk daftar kata kunci (sudah termasuk permutasi)."""
    chosen = [p for p in (providers or ["aws", "gcs"]) if p in PROVIDERS]
    checker = BucketChecker(client, allow_write=allow_write, azure_account=account, r2_account=account)
    all_names: list[str] = []
    for n in names:
        for b in generate_bucket_names(n, permute=permute):
            if b not in all_names:
                all_names.append(b)
    sem = asyncio.Semaphore(max(1, concurrency))
    results: list[dict[str, Any]] = []

    async def one(provider: str, bucket: str) -> None:
        async with sem:
            if provider in ("azure", "r2") and not account:
                return
            res = await checker.check(provider, bucket, deep=deep)
            results.append(res)

    await asyncio.gather(*(one(p, b) for p in chosen for b in all_names))
    existing = [r for r in results if r.get("exists")]
    public = [r for r in existing if r.get("public")]
    if log:
        log(f"  bucket: {len(all_names)} nama × {len(chosen)} provider = {len(results)} cek, {len(existing)} ada, {len(public)} publik")
    return {"names_checked": len(all_names), "providers": chosen, "results": results, "existing": existing, "public": public, "write_test_enabled": allow_write}


def bucket_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for r in report.get("results") or []:
        if not r.get("exists"):
            continue
        name = r["bucket"]
        provider = r["provider"]
        url = r.get("url", "")
        perms = r.get("permissions") or {}
        wt = r.get("write_test") or {}
        objects = ", ".join(str(o) for o in (r.get("objects") or [])[:8])
        if r.get("listable") or r.get("public"):
            sev = "critical" if wt.get("writable") else "high"
            findings.append(Finding(
                target=target, module="osint/cloud_buckets",
                name=f"Bucket {provider.upper()} dapat diakses publik: {name}",
                severity=sev, confidence="high",
                evidence=(
                    f"Provider: {provider}\nBucket: {name}\nURL: {url}\nStatus: {r.get('status')}\n"
                    f"Jumlah objek: {r.get('object_count')}\nContoh objek: {objects or '-'}\n"
                    f"Permission: {perms}\nUji tulis (opt-in): {wt or 'tidak dijalankan'}"
                ),
                remediation=(
                    "Blokir akses publik pada bucket/container (Block Public Access / IAM policy), aktifkan "
                    "autentikasi untuk list, audit objek yang mungkin sudah terekspos, dan aktifkan logging akses."
                ),
                cwe="CWE-284", cvss=9.1 if wt.get("writable") else 7.5,
                meta={"provider": provider, "bucket": name, "url": url, "objects": r.get("objects") or [], "writable": bool(wt.get("writable"))},
            ))
        elif perms.get("public-read-acl") or perms.get("public-policy") or r.get("status") == "container-public-no-list":
            findings.append(Finding(
                target=target, module="osint/cloud_buckets",
                name=f"Bucket {provider.upper()} memiliki izin publik: {name}",
                severity="medium", confidence="medium",
                evidence=f"Provider: {provider}\nBucket: {name}\nURL: {url}\nStatus: {r.get('status')}\nPermission: {perms}",
                remediation="Tinjau ACL/policy bucket; hapus grant AllUsers dan batasi list/write.", cwe="CWE-732", cvss=5.3,
                meta={"provider": provider, "bucket": name, "url": url, "permissions": perms},
            ))
    return findings
