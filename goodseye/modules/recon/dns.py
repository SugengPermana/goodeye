"""DNS lookup async (A, AAAA, MX, TXT, NS, CNAME, SOA, CAA) + reverse DNS."""
from __future__ import annotations

import asyncio
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.reversename

RECORD_TYPES = ("A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA")


def make_resolver(timeout: float = 5.0) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout * 1.5
    try:
        resolver.cache = None
    except Exception:
        pass
    return resolver


def _clean_txt(value: str) -> str:
    text = str(value)
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    return text.replace('" "', "")


async def query_records(domain: str, rtypes: tuple[str, ...] | list[str] = RECORD_TYPES,
                        resolver: Any = None, timeout: float = 5.0) -> dict[str, list[str]]:
    """Query record DNS; tipe yang gagal/kosong dilewati (degradasi anggun)."""
    resolver = resolver or make_resolver(timeout)

    async def one(rtype: str) -> tuple[str, list[str]]:
        try:
            answer = await resolver.resolve(domain, rtype, raise_on_no_answer=False)
            values: list[str] = []
            if answer is not None:
                for rdata in answer:
                    text = _clean_txt(rdata.to_text()) if rtype == "TXT" else rdata.to_text()
                    if text:
                        values.append(text)
            return rtype, values
        except Exception:
            return rtype, []

    results = await asyncio.gather(*(one(rt) for rt in rtypes))
    return {rtype: values for rtype, values in results if values}


async def resolve_host(host: str, resolver: Any = None, rtype: str = "A", timeout: float = 4.0) -> list[str]:
    resolver = resolver or make_resolver(timeout)
    try:
        answer = await resolver.resolve(host, rtype, raise_on_no_answer=False)
        if answer is None:
            return []
        return [r.to_text() for r in answer]
    except Exception:
        return []


async def resolve_cnames(host: str, resolver: Any = None, timeout: float = 4.0) -> list[str]:
    """Ikuti rantai CNAME (maks 8 hop) dan kembalikan daftar target CNAME."""
    resolver = resolver or make_resolver(timeout)
    targets: list[str] = []
    current = host.rstrip(".")
    for _ in range(8):
        try:
            answer = await resolver.resolve(current, "CNAME", raise_on_no_answer=False)
        except Exception:
            break
        if answer is None or len(answer) == 0:
            break
        try:
            target = next(iter(answer)).to_text().rstrip(".")
        except StopIteration:
            break
        targets.append(target)
        current = target
    return targets


async def reverse_dns(ip: str, resolver: Any = None, timeout: float = 4.0) -> str | None:
    resolver = resolver or make_resolver(timeout)
    try:
        rev = dns.reversename.from_address(ip)
        answer = await resolver.resolve(rev, "PTR", raise_on_no_answer=False)
        if answer is None:
            return None
        for rdata in answer:
            return rdata.to_text().rstrip(".")
    except Exception:
        return None
    return None


async def lookup_domain(domain: str, rtypes: tuple[str, ...] | list[str] = RECORD_TYPES,
                        resolver: Any = None, timeout: float = 5.0) -> dict[str, Any]:
    domain = domain.strip().lower().rstrip(".")
    records = await query_records(domain, rtypes, resolver=resolver, timeout=timeout)
    assets: list[dict] = []
    for rtype, values in records.items():
        for v in values:
            assets.append({"kind": "dns", "value": f"{rtype} {v}", "meta": {"domain": domain, "type": rtype}})
    return {"domain": domain, "records": records, "assets": assets}


def extract_ips(records: dict[str, list[str]]) -> list[str]:
    ips: list[str] = []
    for key in ("A", "AAAA"):
        for v in records.get(key, []):
            if v not in ips:
                ips.append(v)
    return ips
