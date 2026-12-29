"""Exposure checks read-only: Redis, Elasticsearch, Docker API, Kubernetes API, Jenkins,
MongoDB, Memcached, FTP anonymous. Default credential test hanya opt-in.
"""
from __future__ import annotations

import asyncio
import json
import re
import socket
import struct
from typing import Any, Callable

from ...core.findings import Finding

DEFAULT_REDIS_PASSWORDS = ["redis", "password", "admin", "root", "123456", "changeme", "redis123"]
DEFAULT_ES_CREDS = [("elastic", "changeme"), ("elastic", "elastic"), ("admin", "admin")]


async def _tcp(host: str, port: int, timeout: float = 4.0):
    return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)


async def _http_get(host: str, port: int, path: str, *, timeout: float = 5.0, headers: dict[str, str] | None = None,
                    tls: bool = False, auth: tuple[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    import base64
    import ssl

    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    reader, writer = await _tcp(host, port, timeout)
    try:
        hdrs = {"Host": f"{host}:{port}", "User-Agent": "GoodsEye/2.0", "Accept": "*/*", "Connection": "close"}
        if headers:
            hdrs.update(headers)
        if auth:
            hdrs["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        writer.write(req.encode())
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(262_144), timeout=timeout)
        text = raw.decode("utf-8", errors="replace")
        head, _, body = text.partition("\r\n\r\n")
        lines = head.split("\r\n")
        status = 0
        if lines and lines[0].startswith("HTTP/"):
            try:
                status = int(lines[0].split()[1])
            except (IndexError, ValueError):
                status = 0
        resp_headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                resp_headers[k.strip().lower()] = v.strip()
        return status, resp_headers, body
    finally:
        try:
            writer.close()
        except Exception:
            pass


# --------------------------------------------------------------------------
# Redis
# --------------------------------------------------------------------------
async def check_redis(host: str, port: int, *, default_creds: bool = False, timeout: float = 4.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "redis", "port": port, "exposed": False, "auth_required": None}
    try:
        reader, writer = await _tcp(host, port, timeout)
    except Exception as exc:
        return {**result, "error": str(exc)}
    try:
        writer.write(b"PING\r\n")
        await writer.drain()
        line = (await asyncio.wait_for(reader.readline(), timeout=timeout)).decode("utf-8", "replace").strip()
        result["ping"] = line
        if line.startswith("-NOAUTH") or line.startswith("-WRONGPASS"):
            result["auth_required"] = True
            if default_creds:
                tried: list[str] = []
                for pw in DEFAULT_REDIS_PASSWORDS:
                    writer.write(f"AUTH {pw}\r\n".encode())
                    await writer.drain()
                    reply = (await asyncio.wait_for(reader.readline(), timeout=timeout)).decode("utf-8", "replace").strip()
                    tried.append(pw if reply.startswith("+OK") else "-")
                    if reply.startswith("+OK"):
                        result.update({"exposed": True, "weak_password": pw, "auth_required": True})
                        break
                result["default_creds_tried"] = len(tried)
            return result
        if line.startswith("+PONG") or line.startswith("-ERR"):
            result["exposed"] = True
            result["auth_required"] = False
            writer.write(b"INFO server\r\n")
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(8192), timeout=timeout)
            text = raw.decode("utf-8", "replace")
            for key in ("redis_version", "os", "tcp_port", "config_file"):
                m = re.search(rf"{key}:([^\r\n]+)", text)
                if m:
                    result[key] = m.group(1).strip()
            writer.write(b"DBSIZE\r\n")
            await writer.drain()
            db = (await asyncio.wait_for(reader.readline(), timeout=timeout)).decode("utf-8", "replace").strip()
            result["dbsize"] = db
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        try:
            writer.close()
        except Exception:
            pass
    return result


# --------------------------------------------------------------------------
# Elasticsearch / OpenSearch
# --------------------------------------------------------------------------
async def check_elasticsearch(host: str, port: int, *, default_creds: bool = False, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "elasticsearch", "port": port, "exposed": False}
    try:
        status, _, body = await _http_get(host, port, "/", timeout=timeout)
    except Exception as exc:
        return {**result, "error": str(exc)}
    result["http_status"] = status
    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        if isinstance(data, dict) and ("version" in data or "cluster_name" in data):
            ver = data.get("version") or {}
            result.update({"exposed": True, "cluster_name": data.get("cluster_name"), "version": ver.get("number") if isinstance(ver, dict) else str(ver), "lucene_version": (ver.get("lucene_version") if isinstance(ver, dict) else None)})
            try:
                st, _, cbody = await _http_get(host, port, "/_cat/indices?format=json&h=index,docs.count,store.size", timeout=timeout)
                if st == 200:
                    try:
                        idx = json.loads(cbody)
                        if isinstance(idx, list):
                            result["indices"] = [str(i.get("index")) for i in idx[:40] if isinstance(i, dict)]
                            result["index_count"] = len(idx)
                    except ValueError:
                        pass
            except Exception:
                pass
    elif status == 401 and default_creds:
        for user, pw in DEFAULT_ES_CREDS:
            try:
                st, _, body = await _http_get(host, port, "/", timeout=timeout, auth=(user, pw))
            except Exception:
                continue
            if st == 200 and '"version"' in body:
                result.update({"exposed": True, "weak_credentials": f"{user}:{pw}"})
                break
    return result


# --------------------------------------------------------------------------
# Docker Engine API
# --------------------------------------------------------------------------
async def check_docker(host: str, port: int, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "docker", "port": port, "exposed": False}
    for scheme_tls in ((False,) if port != 2376 else (True,)):
        try:
            status, _, body = await _http_get(host, port, "/version", timeout=timeout, tls=scheme_tls)
        except Exception as exc:
            return {**result, "error": str(exc)}
        result["http_status"] = status
        if status in (401, 403):
            result["auth_required"] = True
            return result
        if status == 200:
            try:
                data = json.loads(body)
            except ValueError:
                return result
            if isinstance(data, dict) and ("ApiVersion" in data or "Components" in data):
                result.update({"exposed": True, "api_version": data.get("ApiVersion"), "version": data.get("Version"), "os": data.get("Os"), "arch": data.get("Arch"), "tls": scheme_tls})
                for path, key in (("/containers/json?limit=20", "containers"), ("/images/json?limit=20", "images"), ("/info", "info")):
                    try:
                        st, _, b = await _http_get(host, port, path, timeout=timeout, tls=scheme_tls)
                        if st == 200:
                            data2 = json.loads(b)
                            if key in ("containers", "images") and isinstance(data2, list):
                                result[f"{key}_count"] = len(data2)
                                result[key] = [str((c.get("Names") or [c.get("Id", "")[:12]])[0] if isinstance(c.get("Names"), list) and c.get("Names") else c.get("Id", "")[:12]) for c in data2[:25] if isinstance(c, dict)]
                            elif key == "info" and isinstance(data2, dict):
                                result["info"] = {k: data2.get(k) for k in ("ServerVersion", "OperatingSystem", "Name", "DockerRootDir", "KernelVersion")}
                    except Exception:
                        continue
                return result
    return result


# --------------------------------------------------------------------------
# Kubernetes API
# --------------------------------------------------------------------------
async def check_kubernetes(host: str, port: int, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "kubernetes", "port": port, "exposed": False, "anonymous_allowed": False}
    tls = port in (443, 6443, 8443, 10250) or port != 8080
    try:
        status, _, body = await _http_get(host, port, "/version", timeout=timeout, tls=tls)
    except Exception as exc:
        return {**result, "error": str(exc)}
    result["http_status"] = status
    if status == 401 or status == 403:
        result["auth_required"] = True
        return result
    if status == 200:
        try:
            data = json.loads(body)
        except ValueError:
            return result
        if isinstance(data, dict) and ("gitVersion" in data or "major" in data):
            result.update({"exposed": True, "anonymous_allowed": True, "git_version": data.get("gitVersion"), "platform": data.get("platform")})
            for path, key in (("/api/v1/pods?limit=10", "pods"), ("/api/v1/namespaces?limit=20", "namespaces"), ("/api/v1/secrets?limit=5", "secrets")):
                try:
                    st, _, b = await _http_get(host, port, path, timeout=timeout, tls=tls)
                    if st == 200:
                        data2 = json.loads(b)
                        items = data2.get("items") if isinstance(data2, dict) else None
                        result[f"{key}_accessible"] = True
                        if key == "pods" and isinstance(items, list):
                            result["pods"] = [str((i.get("metadata") or {}).get("name")) for i in items[:20] if isinstance(i, dict)]
                            result["pod_count"] = len(items)
                        elif key == "namespaces" and isinstance(items, list):
                            result["namespaces"] = [str((i.get("metadata") or {}).get("name")) for i in items[:30] if isinstance(i, dict)]
                        elif key == "secrets" and isinstance(items, list):
                            result["secrets_accessible_count"] = len(items)
                except Exception:
                    continue
    return result


# --------------------------------------------------------------------------
# Jenkins
# --------------------------------------------------------------------------
async def check_jenkins(host: str, port: int, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "jenkins", "port": port, "exposed": False}
    try:
        status, headers, body = await _http_get(host, port, "/api/json", timeout=timeout)
    except Exception as exc:
        return {**result, "error": str(exc)}
    result["http_status"] = status
    if status == 200 and ("nodeName" in body or '"mode"' in body):
        try:
            data = json.loads(body)
        except ValueError:
            data = {}
        jobs = data.get("jobs") if isinstance(data.get("jobs"), list) else []
        result.update({"exposed": True, "mode": data.get("mode"), "node_name": data.get("nodeName"), "job_count": len(jobs), "jobs": [str(j.get("name")) for j in jobs[:30] if isinstance(j, dict)]})
        try:
            st, _, script_body = await _http_get(host, port, "/script", timeout=timeout)
            if st == 200 and ("Groovy" in script_body or "script" in script_body.lower()):
                result["script_console_accessible"] = True
        except Exception:
            pass
    elif status in (401, 403):
        result["auth_required"] = True
    return result


# --------------------------------------------------------------------------
# Memcached / CouchDB
# --------------------------------------------------------------------------
async def check_memcached(host: str, port: int, *, timeout: float = 4.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "memcached", "port": port, "exposed": False}
    try:
        reader, writer = await _tcp(host, port, timeout)
        writer.write(b"stats\r\n")
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(8192), timeout=timeout)
        text = raw.decode("utf-8", "replace")
        if text.startswith("STAT "):
            result["exposed"] = True
            stats = dict(re.findall(r"STAT (\S+) (\S+)", text))
            result["version"] = stats.get("version")
            result["curr_items"] = stats.get("curr_items")
            result["bytes"] = stats.get("bytes")
        writer.close()
    except Exception as exc:
        result["error"] = str(exc)
    return result


async def check_couchdb(host: str, port: int, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "couchdb", "port": port, "exposed": False}
    try:
        status, _, body = await _http_get(host, port, "/_all_dbs", timeout=timeout)
    except Exception as exc:
        return {**result, "error": str(exc)}
    result["http_status"] = status
    if status == 200 and body.strip().startswith("["):
        try:
            dbs = json.loads(body)
        except ValueError:
            dbs = []
        result.update({"exposed": True, "databases": [str(d) for d in dbs[:30]] if isinstance(dbs, list) else [], "db_count": len(dbs) if isinstance(dbs, list) else 0})
    elif status == 401:
        result["auth_required"] = True
    return result


# --------------------------------------------------------------------------
# FTP anonymous
# --------------------------------------------------------------------------
async def check_ftp_anonymous(host: str, port: int = 21, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "ftp", "port": port, "anonymous_allowed": False}
    try:
        reader, writer = await _tcp(host, port, timeout)

        async def read_reply() -> tuple[int, str]:
            line = (await asyncio.wait_for(reader.readline(), timeout=timeout)).decode("utf-8", "replace").strip()
            return (int(line[:3]) if line[:3].isdigit() else 0), line

        code, banner = await read_reply()
        result["banner"] = banner[:160]
        if code != 220:
            return result
        writer.write(b"USER anonymous\r\n")
        await writer.drain()
        code, _ = await read_reply()
        if code in (230, 331):
            if code == 331:
                writer.write(b"PASS anonymous@example.com\r\n")
                await writer.drain()
                code, _ = await read_reply()
            if code == 230:
                result["anonymous_allowed"] = True
                writer.write(b"PWD\r\n")
                await writer.drain()
                _, pwd = await read_reply()
                result["pwd"] = pwd
                writer.write(b"LIST\r\n")
                await writer.drain()
                code, msg = await read_reply()
                if code in (125, 150):
                    try:
                        data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
                        result["listing_excerpt"] = data.decode("utf-8", "replace")[:500]
                    except Exception:
                        pass
        writer.write(b"QUIT\r\n")
        await writer.drain()
        writer.close()
    except Exception as exc:
        result["error"] = str(exc)
    return result


# --------------------------------------------------------------------------
# MongoDB (OP_MSG hello minimal BSON)
# --------------------------------------------------------------------------
def _bson_cstr(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


def _bson_encode(doc: dict[str, Any]) -> bytes:
    body = b""
    for k, v in doc.items():
        if isinstance(v, bool):
            body += b"\x08" + _bson_cstr(k) + (b"\x01" if v else b"\x00")
        elif isinstance(v, int):
            body += b"\x10" + _bson_cstr(k) + struct.pack("<i", v)
        elif isinstance(v, float):
            body += b"\x01" + _bson_cstr(k) + struct.pack("<d", v)
        elif isinstance(v, str):
            raw = v.encode("utf-8") + b"\x00"
            body += b"\x02" + _bson_cstr(k) + struct.pack("<i", len(raw)) + raw
        elif isinstance(v, dict):
            sub = _bson_encode(v)
            body += b"\x03" + _bson_cstr(k) + sub
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _bson_decode(data: bytes, pos: int = 0) -> dict[str, Any]:
    if pos + 4 > len(data):
        return {}
    length = struct.unpack_from("<i", data, pos)[0]
    end = min(len(data), pos + length)
    pos += 4
    out: dict[str, Any] = {}
    while pos < end - 1:
        etype = data[pos]
        pos += 1
        zero = data.find(b"\x00", pos, end)
        if zero < 0:
            break
        key = data[pos:zero].decode("utf-8", "replace")
        pos = zero + 1
        if etype == 0x01 and pos + 8 <= end:
            out[key] = struct.unpack_from("<d", data, pos)[0]
            pos += 8
        elif etype == 0x02 and pos + 4 <= end:
            slen = struct.unpack_from("<i", data, pos)[0]
            pos += 4
            out[key] = data[pos:pos + slen - 1].decode("utf-8", "replace")
            pos += slen
        elif etype == 0x08 and pos < end:
            out[key] = bool(data[pos])
            pos += 1
        elif etype == 0x10 and pos + 4 <= end:
            out[key] = struct.unpack_from("<i", data, pos)[0]
            pos += 4
        elif etype == 0x12 and pos + 8 <= end:
            out[key] = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        elif etype in (0x03, 0x04) and pos + 4 <= end:
            sublen = struct.unpack_from("<i", data, pos)[0]
            if etype == 0x03:
                out[key] = _bson_decode(data, pos)
            else:
                sub = _bson_decode(data, pos)
                out[key] = list(sub.values()) if isinstance(sub, dict) else sub
            pos += sublen
        elif etype == 0x05 and pos + 5 <= end:
            blen = struct.unpack_from("<i", data, pos)[0]
            pos += 5 + blen
        elif etype == 0x07 and pos + 12 <= end:
            out[key] = data[pos:pos + 12].hex()
            pos += 12
        elif etype == 0x09 and pos + 8 <= end:
            out[key] = struct.unpack_from("<q", data, pos)[0]
            pos += 8
        elif etype == 0x0A:
            out[key] = None
        elif etype == 0x11 and pos + 8 <= end:
            pos += 8
        elif etype == 0x13 and pos + 16 <= end:
            pos += 16
        else:
            break
    return out


async def check_mongodb(host: str, port: int = 27017, *, timeout: float = 5.0) -> dict[str, Any]:
    result: dict[str, Any] = {"service": "mongodb", "port": port, "exposed": False, "auth_required": None}
    try:
        reader, writer = await _tcp(host, port, timeout)
    except Exception as exc:
        return {**result, "error": str(exc)}
    try:
        doc = _bson_encode({"hello": 1, "$db": "admin"})
        payload = struct.pack("<I", 0) + b"\x00" + doc
        header = struct.pack("<iiii", 16 + len(payload), 1, 0, 2013)
        writer.write(header + payload)
        await writer.drain()
        resp_header = await asyncio.wait_for(reader.readexactly(16), timeout=timeout)
        msg_len = struct.unpack("<i", resp_header[:4])[0]
        body = await asyncio.wait_for(reader.readexactly(min(max(msg_len - 16, 0), 65536)), timeout=timeout)
        # flagBits(4) + kind(1) + BSON doc
        if len(body) > 5 and body[4] == 0:
            reply = _bson_decode(body, 5)
            result["reply"] = {k: reply.get(k) for k in ("ok", "isWritablePrimary", "maxWireVersion", "setName", "msg") if k in reply}
            if reply.get("ok") == 1:
                result.update({"exposed": True, "auth_required": False, "hello_ok": True})
            elif reply.get("ok") == 0:
                result.update({"auth_required": True, "code": reply.get("code"), "code_name": reply.get("codeName")})
    except Exception as exc:
        result["error"] = str(exc)
    finally:
        try:
            writer.close()
        except Exception:
            pass
    return result


# --------------------------------------------------------------------------
# Orkestrasi
# --------------------------------------------------------------------------
def _exposure_findings(result: dict[str, Any], host: str) -> list[Finding]:
    svc = result.get("service")
    port = result.get("port")
    target = f"{host}:{port}"
    ev = json.dumps(result, ensure_ascii=False, indent=2, default=str)[:3500]
    findings: list[Finding] = []
    if svc == "redis" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="Redis terekspos tanpa autentikasi",
            severity="critical", confidence="high",
            evidence=f"Host: {target}\n{ev}",
            remediation="Aktifkan requirepass/ACL, bind ke 127.0.0.1 atau jaringan internal, dan blokir port dari internet.",
            cwe="CWE-306", cvss=9.8, meta={"service": "redis", "port": port},
        ))
        if result.get("weak_password"):
            findings.append(Finding(target=target, module="network/exposure", name="Redis memakai password default/lemah", severity="critical", confidence="high", evidence=ev, remediation="Ganti password Redis dengan nilai acak kuat dan batasi akses jaringan.", cwe="CWE-521", cvss=9.8))
    elif svc == "elasticsearch" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure",
            name="Elasticsearch/OpenSearch dapat diakses tanpa autentikasi" + (" (kredensial default)" if result.get("weak_credentials") else ""),
            severity="critical" if not result.get("weak_credentials") else "critical", confidence="high",
            evidence=f"Host: {target}\n{ev}",
            remediation="Aktifkan security (xpack.security / OpenSearch security), ganti kredensial default, dan batasi akses jaringan.",
            cwe="CWE-306", cvss=9.1 if not result.get("weak_credentials") else 9.8, meta={"service": "elasticsearch", "port": port},
        ))
    elif svc == "docker" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="Docker Engine API terekspos tanpa TLS/auth",
            severity="critical", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Jangan expose Docker socket/API ke jaringan; gunakan TLS mutual auth (port 2376) atau SSH tunnel.",
            cwe="CWE-306", cvss=9.8, meta={"service": "docker", "port": port},
        ))
    elif svc == "kubernetes" and result.get("exposed"):
        sev = "critical" if result.get("secrets_accessible") or result.get("pods_accessible") else "high"
        findings.append(Finding(
            target=target, module="network/exposure",
            name="Kubernetes API mengizinkan akses anonim" + (" (resource sensitif dapat dibaca)" if result.get("pods_accessible") or result.get("secrets_accessible") else ""),
            severity=sev, confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Nonaktifkan anonymous auth (--anonymous-auth=false), aktifkan RBAC ketat, dan batasi akses API server ke jaringan tepercaya.",
            cwe="CWE-306", cvss=9.8 if sev == "critical" else 7.5, meta={"service": "kubernetes", "port": port},
        ))
    elif svc == "jenkins" and result.get("exposed"):
        script = bool(result.get("script_console_accessible"))
        findings.append(Finding(
            target=target, module="network/exposure",
            name="Jenkins dapat diakses tanpa autentikasi" + (" & Script Console terekspos" if script else ""),
            severity="critical" if script else "high", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Aktifkan matriks keamanan Jenkins, nonaktifkan akses anonim, dan batasi Script Console ke admin.",
            cwe="CWE-306", cvss=9.8 if script else 7.5, meta={"service": "jenkins", "port": port},
        ))
    elif svc == "memcached" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="Memcached terekspos tanpa autentikasi",
            severity="high", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Bind Memcached ke localhost/internal, aktifkan SASL bila perlu, dan blokir UDP/TCP 11211 dari internet.",
            cwe="CWE-306", cvss=7.5, meta={"service": "memcached", "port": port},
        ))
    elif svc == "couchdb" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="CouchDB Admin Party (tanpa autentikasi)",
            severity="critical", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Konfigurasikan admin user/password pada CouchDB dan batasi akses port 5984.", cwe="CWE-306", cvss=9.8,
            meta={"service": "couchdb", "port": port},
        ))
    elif svc == "mongodb" and result.get("exposed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="MongoDB menerima koneksi tanpa autentikasi",
            severity="critical", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Aktifkan authorization (--auth), buat user admin, bind ke localhost/jaringan internal, dan blokir port 27017 dari internet.",
            cwe="CWE-306", cvss=9.8, meta={"service": "mongodb", "port": port},
        ))
    elif svc == "ftp" and result.get("anonymous_allowed"):
        findings.append(Finding(
            target=target, module="network/exposure", name="FTP anonymous login diizinkan",
            severity="medium", confidence="high", evidence=f"Host: {target}\n{ev}",
            remediation="Nonaktifkan anonymous FTP, gunakan SFTP/FTPS dengan autentikasi kuat, dan batasi direktori.",
            cwe="CWE-287", cvss=6.5, meta={"service": "ftp", "port": port},
        ))
    return findings


def _service_for_port(port: int, hint: str = "") -> str | None:
    hint = (hint or "").lower()
    if port == 6379 or "redis" in hint:
        return "redis"
    if port in (9200, 9300) or "elastic" in hint or "opensearch" in hint:
        return "elasticsearch"
    if port in (2375, 2376) or "docker" in hint:
        return "docker"
    if port in (6443, 10250) or "kube" in hint:
        return "kubernetes"
    if port in (8080, 8443, 50000) and "jenkins" in hint:
        return "jenkins"
    if port == 11211 or "memcached" in hint:
        return "memcached"
    if port == 5984 or "couch" in hint:
        return "couchdb"
    if port == 27017 or "mongo" in hint:
        return "mongodb"
    if port == 21 or hint == "ftp":
        return "ftp"
    return None


async def check_service_exposure(host: str, port: int, hint: str = "", *, default_creds: bool = False, timeout: float = 5.0) -> dict[str, Any] | None:
    svc = _service_for_port(port, hint)
    if not svc:
        return None
    try:
        if svc == "redis":
            return await check_redis(host, port, default_creds=default_creds, timeout=timeout)
        if svc == "elasticsearch":
            return await check_elasticsearch(host, port, default_creds=default_creds, timeout=timeout)
        if svc == "docker":
            return await check_docker(host, port, timeout=timeout)
        if svc == "kubernetes":
            return await check_kubernetes(host, port, timeout=timeout)
        if svc == "jenkins":
            return await check_jenkins(host, port, timeout=timeout)
        if svc == "memcached":
            return await check_memcached(host, port, timeout=timeout)
        if svc == "couchdb":
            return await check_couchdb(host, port, timeout=timeout)
        if svc == "mongodb":
            return await check_mongodb(host, port, timeout=timeout)
        if svc == "ftp":
            return await check_ftp_anonymous(host, port, timeout=timeout)
    except Exception as exc:
        return {"service": svc, "port": port, "error": str(exc)}
    return None


async def check_exposures(host: str, services: list[dict[str, Any]], *, default_creds: bool = False,
                          log: Callable[[str], None] | None = None, timeout: float = 5.0) -> dict[str, Any]:
    """services: list {port, service?, product?}. Return {findings, assets, results}."""
    sem = asyncio.Semaphore(6)
    results: list[dict[str, Any]] = []

    async def one(item: dict[str, Any]) -> None:
        port = int(item.get("port") or 0)
        hint = " ".join(str(item.get(k) or "") for k in ("service", "product", "banner")).lower()
        async with sem:
            res = await check_service_exposure(host, port, hint, default_creds=default_creds, timeout=timeout)
        if res is not None and (res.get("exposed") or res.get("anonymous_allowed") or res.get("auth_required") is not None or res.get("error")):
            results.append(res)

    await asyncio.gather(*(one(s) for s in services))
    findings: list[Finding] = []
    assets: list[dict[str, Any]] = []
    for res in results:
        findings.extend(_exposure_findings(res, host))
        if res.get("exposed") or res.get("anonymous_allowed"):
            assets.append({"kind": "service-exposure", "value": f"{host}:{res['port']}/{res['service']}", "meta": {k: res.get(k) for k in ("service", "port", "version", "auth_required", "anonymous_allowed")}})
    if log:
        log(f"  exposure checks: {len(results)} layanan diperiksa, {len(findings)} temuan")
    return {"results": results, "findings": findings, "assets": assets}
