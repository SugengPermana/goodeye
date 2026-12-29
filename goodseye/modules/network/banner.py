"""Banner grabbing & service fingerprint (tanpa dependency eksternal)."""
from __future__ import annotations

import asyncio
import re
import ssl
from typing import Any

from .portscan import service_name

_HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8088, 8888, 3000, 5000, 5001, 9000, 9090, 9200, 5601, 2375, 2376, 6443, 10250, 8500}
_TLS_HINT_PORTS = {443, 8443, 9443, 993, 995, 465, 636, 990, 8444, 10443, 4443}
_SERVICE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssh", re.compile(r"(?i)^SSH-[\d.]+-")),
    ("ftp", re.compile(r"(?i)^220[- ].*(?:ftp|vsftpd|proftpd|filezilla|pure-ftpd)")),
    ("smtp", re.compile(r"(?i)^220[- ].*(?:smtp|postfix|sendmail|exim|mail server|esmtp)")),
    ("pop3", re.compile(r"(?i)^\+OK.*(?:pop|dovecot|qpopper)")),
    ("imap", re.compile(r"(?i)^\* OK.*(?:imap|dovecot|cyrus)")),
    ("redis", re.compile(r"(?i)^[-+](?:PONG|NOAUTH|ERR|DENIED)")),
    ("memcached", re.compile(r"(?i)^(?:STAT |ERROR|VERSION )")),
    ("mysql", re.compile(r"(?i)mysql_native_password|mariadb|mysql")),
    ("telnet", re.compile(r"(?i)(?:login:|username:|password:|\xff\xfd)")),
    ("mongodb", re.compile(r"(?i)mongodb|ismaster|It looks like you are trying to access MongoDB")),
    ("vmware", re.compile(r"(?i)vmware|esxi")),
    ("rdp", re.compile(r"^\x03\x00\x00")),
    ("vnc", re.compile(r"(?i)^RFB \d{3}\.\d{3}")),
]


def parse_banner(raw: bytes | str, port: int | None = None) -> dict[str, Any]:
    """Identifikasi service/banner/product dari data mentah."""
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    first_line = text.splitlines()[0].strip() if text.strip() else ""
    service = ""
    for name, rx in _SERVICE_PATTERNS:
        if rx.search(text[:4000]) or rx.search(first_line):
            service = name
            break
    product = ""
    server = ""
    m = re.search(r"(?im)^Server:\s*([^\r\n]+)", text[:8000])
    if m:
        server = m.group(1).strip()[:120]
    m = re.search(r"(?im)^(?:X-Powered-By|X-AspNet-Version|X-Generator):\s*([^\r\n]+)", text[:8000])
    powered = m.group(1).strip()[:120] if m else ""
    if re.match(r"(?i)^HTTP/\d(?:\.\d)?\s+\d{3}", first_line):
        service = "http"
        body_title = re.search(r"(?is)<title[^>]*>([^<]{1,160})</title>", text)
        product = " ".join(x for x in [server, powered, (body_title.group(1).strip() if body_title else "")] if x)[:200] or "HTTP service"
    elif service == "ssh":
        product = first_line[:120]
    elif service == "ftp":
        product = first_line[:120]
    elif service == "smtp":
        product = first_line[:120]
    elif service == "redis":
        product = first_line[:80]
    elif service:
        product = first_line[:120] or service
    elif port is not None:
        service = service_name(port) if service_name(port) != "unknown" else (first_line[:30] or "unknown")
        product = first_line[:120]
    elif first_line:
        service = "unknown"
        product = first_line[:120]
    return {"service": service or "unknown", "banner": first_line[:200], "product": product, "server": server, "powered_by": powered, "raw_excerpt": text[:600]}


async def _read_some(reader: asyncio.StreamReader, timeout: float, limit: int = 8192) -> bytes:
    try:
        return await asyncio.wait_for(reader.read(limit), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return b""


async def _grab(host: str, port: int, *, timeout: float, probe: bytes | None, tls: bool) -> bytes:
    ssl_ctx = None
    if tls:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=ssl_ctx), timeout=timeout)
    except Exception:
        return b""
    data = b""
    try:
        if probe is not None:
            writer.write(probe)
            await writer.drain()
            data = await _read_some(reader, timeout)
        else:
            data = await _read_some(reader, timeout, 2048)
            if not data and not tls and port not in _HTTP_PORTS:
                pass
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass
    return data


def _probe_for(port: int) -> bytes | None:
    if port in _HTTP_PORTS or service_name(port) in ("http", "http-alt", "http-proxy", "https", "https-alt"):
        return f"GET / HTTP/1.0\r\nHost: probe\r\nUser-Agent: GoodsEye/2.0\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    if port == 6379:
        return b"PING\r\nINFO server\r\n"
    if port == 11211:
        return b"version\r\nstats\r\n"
    if port == 2375:
        return b"GET /version HTTP/1.0\r\nHost: probe\r\n\r\n"
    if port in (3306, 5432, 27017):
        return None
    return None


async def grab_banner(host: str, port: int, *, timeout: float = 3.0, service_hint: str | None = None) -> dict[str, Any]:
    """Ambil banner layanan pada host:port; coba HTTP probe dulu untuk port web, lalu raw."""
    probe = _probe_for(port)
    raw = await _grab(host, port, timeout=timeout, probe=probe, tls=False)
    tls_used = False
    if (not raw or raw[:1] == b"\x15" or port in _TLS_HINT_PORTS) and port in _TLS_HINT_PORTS | _HTTP_PORTS:
        # coba TLS (mis. HTTPS di 443/8443 atau HTTP yang dikirim ke port TLS)
        tls_probe = f"GET / HTTP/1.0\r\nHost: probe\r\nUser-Agent: GoodsEye/2.0\r\nConnection: close\r\n\r\n".encode()
        tls_raw = await _grab(host, port, timeout=timeout, probe=tls_probe, tls=True)
        if tls_raw and (not raw or raw[:1] == b"\x15" or tls_raw.startswith(b"HTTP/")):
            raw, tls_used = tls_raw, True
    if not raw and probe is None:
        # layanan greeting (SSH/FTP/SMTP) sudah terbaca di percobaan pertama; coba kirim newline
        raw = await _grab(host, port, timeout=timeout, probe=b"\r\n", tls=False)
    info = parse_banner(raw, port)
    info.update({"port": port, "tls": tls_used, "hint": service_hint or ""})
    return info
