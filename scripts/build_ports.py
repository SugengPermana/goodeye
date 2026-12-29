"""Bangun goodseye/data/ports.json (top 1000 port TCP) dari nmap-services.

Sumber: https://raw.githubusercontent.com/nmap/nmap/master/nmap-services
Jalankan ulang bila perlu:  python scripts/build_ports.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
SRC = HERE / "goodseye" / "data" / "nmap-services.txt"
OUT = HERE / "goodseye" / "data" / "ports.json"


def main() -> int:
    entries: list[tuple[float, int, str]] = []
    seen: set[int] = set()
    for line in SRC.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        name, port_proto, freq_s = parts[0], parts[1], parts[2]
        if "/" not in port_proto:
            continue
        port_s, proto = port_proto.split("/", 1)
        if proto != "tcp":
            continue
        try:
            port = int(port_s)
            freq = float(freq_s)
        except ValueError:
            continue
        if port in seen:
            continue
        seen.add(port)
        entries.append((freq, port, name))
    entries.sort(key=lambda e: (-e[0], e[1]))
    top = [{"port": p, "service": n, "freq": round(f, 5)} for f, p, n in entries[:1000]]
    services = {str(p): n for _, p, n in entries}
    OUT.write_text(
        json.dumps({"top1000": top, "services": services}, separators=(",", ":")),
        encoding="utf-8",
    )
    print(f"top1000={len(top)} services={len(services)} -> {OUT.stat().st_size} bytes", file=sys.stderr)
    SRC.unlink(missing_ok=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
