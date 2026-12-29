"""Port scanner: async TCP connect scan (default), top-1000/range/list, adapter nmap opsional."""
from __future__ import annotations

import asyncio
import json
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from functools import lru_cache
from typing import Any, Callable

from ... import config

_PORTS_CACHE: dict[str, Any] | None = None
_PORT_RE = re.compile(r"^\d{1,5}(?:-\d{1,5})?$")


@lru_cache(maxsize=1)
def _load_ports_file() -> dict[str, Any]:
    path = config.package_data("ports.json")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"top1000": [], "services": {}}


def top1000_ports() -> list[int]:
    return [int(e["port"]) for e in _load_ports_file().get("top1000", [])]


def service_name(port: int) -> str:
    return str(_load_ports_file().get("services", {}).get(str(port), "unknown"))


def parse_ports(spec: Any) -> list[int]:
    """'top1000' | 'top100' | '80,443' | '1-1024' | '22,80,8000-8010' | list[int] → sorted list."""
    if spec is None or spec == "":
        spec = "top1000"
    if isinstance(spec, (list, tuple, set)):
        ports = {int(p) for p in spec if str(p).isdigit() and 1 <= int(p) <= 65535}
        return sorted(ports)
    text = str(spec).strip().lower()
    if text in ("top1000", "top-1000", "default"):
        return top1000_ports()
    if text in ("top100", "top-100"):
        return top1000_ports()[:100]
    if text in ("full", "all", "1-65535"):
        return list(range(1, 65536))
    if text in ("web", "common-web"):
        return sorted([80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9000, 9443, 8008, 8081, 8088, 8181, 8880])
    ports: set[int] = set()
    for part in re.split(r"[,\s]+", text):
        part = part.strip()
        if not part:
            continue
        if "-" in part and _PORT_RE.match(part.replace("-", "-")):
            a, _, b = part.partition("-")
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
            lo, hi = max(1, min(lo, hi)), min(65535, max(lo, hi))
            if hi - lo > 65535:
                continue
            ports.update(range(lo, hi + 1))
        elif part.isdigit():
            p = int(part)
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


async def tcp_connect(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError, Exception):
        return False
    try:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception:
        pass
    return True


async def scan_ports(
    host: str,
    ports: list[int],
    *,
    concurrency: int = 300,
    timeout: float = 1.0,
    progress: Callable[[int, int], None] | None = None,
    log: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Async TCP connect scan. Return list {port, service, open} untuk port terbuka."""
    sem = asyncio.Semaphore(max(1, concurrency))
    open_ports: list[dict[str, Any]] = []
    done = 0
    total = len(ports)
    lock = asyncio.Lock()

    async def one(port: int) -> None:
        nonlocal done
        async with sem:
            ok = await tcp_connect(host, port, timeout)
        async with lock:
            done += 1
            if ok:
                open_ports.append({"port": port, "service": service_name(port), "open": True})
                if log:
                    log(f"  port terbuka: {host}:{port} ({service_name(port)})")
            if progress and (done == total or done % 200 == 0):
                progress(done, total)

    started = time.monotonic()
    await asyncio.gather(*(one(p) for p in ports))
    open_ports.sort(key=lambda x: x["port"])
    if log:
        log(f"  port scan {host}: {total} port dicek dalam {time.monotonic() - started:.1f}s, {len(open_ports)} terbuka")
    return open_ports


# --------------------------------------------------------------------------
# Adapter nmap opsional (SYN scan -sS butuh root, atau -sT)
# --------------------------------------------------------------------------
def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _parse_nmap_xml(xml_text: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        root = ET.fromstring(xml_text.encode("utf-8", errors="replace"))
    except ET.ParseError:
        return out
    for host in root.findall("host"):
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            try:
                pnum = int(port.get("portid", "0"))
            except ValueError:
                continue
            svc = port.find("service")
            name = (svc.get("name") if svc is not None else "") or service_name(pnum)
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""
            out.append({"port": pnum, "service": name, "product": (product + " " + version).strip(), "open": True})
    return sorted(out, key=lambda x: x["port"])


async def nmap_scan(host: str, ports: str = "top1000", *, syn: bool = False, timeout: float = 300.0) -> dict[str, Any]:
    """Jalankan nmap bila tersedia. Return {'used': bool, 'ports': [...], 'note': str}."""
    if not nmap_available():
        return {"used": False, "ports": [], "note": "nmap tidak terpasang; memakai TCP connect scan Python"}
    cmd = ["nmap", "-oX", "-", "-Pn", "--host-timeout", "120s"]
    cmd.append("-sS" if syn else "-sT")
    port_arg = " ".join(str(p) for p in parse_ports(ports)[:1000]) if not isinstance(ports, str) else ports
    if isinstance(ports, str) and ports.lower() in ("top1000", "top100"):
        cmd.append("--top-ports")
        cmd.append("1000" if "1000" in ports.lower() else "100")
    elif isinstance(ports, str) and re.fullmatch(r"[\d,\-]+", ports.strip()):
        cmd.extend(["-p", ports.strip()])
        port_arg = ""
    else:
        cmd.extend(["-p", port_arg])

    def run() -> subprocess.CompletedProcess:
        return subprocess.run(cmd + [host], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")

    try:
        proc = await asyncio.to_thread(run)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"used": False, "ports": [], "note": f"nmap gagal: {exc}"}
    if proc.returncode != 0 and not proc.stdout.strip():
        msg = (proc.stderr or "").strip()[:300]
        return {"used": False, "ports": [], "note": f"nmap gagal (exit {proc.returncode}): {msg}"}
    return {"used": True, "ports": _parse_nmap_xml(proc.stdout), "note": f"nmap {'-sS' if syn else '-sT'}"}
