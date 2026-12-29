"""Subdomain enumeration: Certificate Transparency (crt.sh), passive sources, DNS brute-force + wildcard detection."""
from __future__ import annotations

import asyncio
import re
from typing import Any, Callable

from ...core import wordlist
from ...core.http import HttpClient
from .dns import make_resolver, resolve_host

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")


def _valid_host(host: str) -> bool:
    host = host.strip().lower().rstrip(".")
    if not host or len(host) > 253:
        return False
    return all(_LABEL_RE.match(label) for label in host.split("."))


def parse_crt_sh(rows: Any, domain: str) -> list[str]:
    """Parse respons JSON crt.sh → daftar hostname unik di bawah domain."""
    out: set[str] = set()
    domain = domain.lower().rstrip(".")
    if not isinstance(rows, list):
        return []
    for row in rows:
        if not isinstance(row, dict):
            continue
        for field in ("name_value", "common_name"):
            raw = str(row.get(field) or "")
            for line in raw.splitlines():
                name = line.strip().lower().lstrip("*.").rstrip(".")
                if not name or name == domain:
                    continue
                if name.endswith("." + domain) and _valid_host(name):
                    out.add(name)
    return sorted(out)


def parse_otx(rows: Any, domain: str) -> list[str]:
    out: set[str] = set()
    domain = domain.lower().rstrip(".")
    data = rows.get("passive_dns") if isinstance(rows, dict) else None
    for row in data or []:
        if not isinstance(row, dict):
            continue
        host = str(row.get("hostname") or "").lower().rstrip(".")
        if host and host != domain and host.endswith("." + domain) and _valid_host(host):
            out.add(host)
    return sorted(out)


def parse_hackertarget(text: str, domain: str) -> list[str]:
    out: set[str] = set()
    domain = domain.lower().rstrip(".")
    for line in (text or "").splitlines():
        host = line.split(",", 1)[0].strip().lower().rstrip(".")
        if host and host != domain and host.endswith("." + domain) and _valid_host(host):
            out.add(host)
    return sorted(out)


async def crt_sh(domain: str, client: HttpClient, timeout: float = 30.0) -> list[str]:
    try:
        resp = await client.get(
            "https://crt.sh/",
            params={"q": f"%.{domain}", "output": "json"},
            timeout=timeout,
            allow_out_of_scope=True,
        )
        if resp.status_code != 200:
            return []
        return parse_crt_sh(resp.json(), domain)
    except Exception:
        return []


async def passive_sources(domain: str, client: HttpClient, include_extra: bool = True,
                          log: Callable[[str], None] | None = None) -> dict[str, list[str]]:
    """Sumber pasif: crt.sh, OTX AlienVault, HackerTarget (opsional)."""
    sources: dict[str, list[str]] = {}

    async def _crt():
        return await crt_sh(domain, client, timeout=30.0)

    async def _otx():
        try:
            resp = await client.get(
                f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
                timeout=20.0,
                allow_out_of_scope=True,
            )
            if resp.status_code == 200:
                return parse_otx(resp.json(), domain)
        except Exception:
            pass
        return []

    async def _ht():
        try:
            resp = await client.get(
                "https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=20.0, allow_out_of_scope=True
            )
            if resp.status_code == 200 and "error" not in resp.text[:100].lower():
                return parse_hackertarget(resp.text, domain)
        except Exception:
            pass
        return []

    tasks = {"crt.sh": _crt(), "otx": _otx()}
    if include_extra:
        tasks["hackertarget"] = _ht()
    results = await asyncio.gather(*tasks.values(), return_exceptions=True)
    for name, res in zip(tasks.keys(), results):
        if isinstance(res, Exception):
            res = []
        sources[name] = res
        if log:
            log(f"  pasif {name}: {len(res)} host")
    return sources


async def detect_wildcard(domain: str, resolver: Any = None, samples: int = 3) -> set[str]:
    """Deteksi wildcard DNS dengan me-resolve nama acak; return IP wildcard."""
    import secrets

    resolver = resolver or make_resolver(timeout=4.0)
    wildcard_ips: set[str] = set()
    names = [f"ge-wildcard-{secrets.token_hex(5)}.{domain}" for _ in range(samples)]
    results = await asyncio.gather(*(resolve_host(n, resolver) for n in names))
    for ips in results:
        wildcard_ips.update(ips)
    return wildcard_ips


async def brute_force(domain: str, words: list[str] | None = None, *, resolver: Any = None,
                      concurrency: int = 50, wildcard_ips: set[str] | None = None,
                      log: Callable[[str], None] | None = None) -> list[dict]:
    """DNS brute-force async. Return list {host, ips} (wildcard difilter)."""
    if words is None:
        words = wordlist.load_lines("subdomains.txt")
    resolver = resolver or make_resolver(timeout=3.0)
    if wildcard_ips is None:
        wildcard_ips = await detect_wildcard(domain, resolver)
    sem = asyncio.Semaphore(max(1, concurrency))
    found: list[dict] = []
    wildcard_filtered = 0

    async def check(word: str) -> None:
        nonlocal wildcard_filtered
        word = word.strip().lower()
        if not word or not _LABEL_RE.match(word):
            return
        host = f"{word}.{domain}"
        async with sem:
            ips = await resolve_host(host, resolver)
        if not ips:
            return
        if wildcard_ips and set(ips).issubset(wildcard_ips):
            wildcard_filtered += 1
            return
        found.append({"host": host, "ips": ips})

    await asyncio.gather(*(check(w) for w in words))
    if log:
        log(f"  brute-force: {len(words)} kata, {len(found)} host ditemukan, {wildcard_filtered} difilter (wildcard)")
    return sorted(found, key=lambda x: x["host"])


async def enumerate_subdomains(domain: str, client: HttpClient, *, passive: bool = True, brute: bool = True,
                               wordlist_path: str | None = None, resolver: Any = None,
                               concurrency: int = 50, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    domain = domain.strip().lower().rstrip(".")
    hostnames: dict[str, dict] = {}
    sources_map: dict[str, list[str]] = {}

    if passive:
        sources = await passive_sources(domain, client, log=log)
        for source, hosts in sources.items():
            sources_map[source] = hosts
            for h in hosts:
                hostnames.setdefault(h, {"host": h, "ips": [], "sources": []})["sources"].append(source)
    wildcard_ips: set[str] = set()
    if brute:
        words: list[str] = []
        if wordlist_path:
            try:
                with open(wordlist_path, encoding="utf-8", errors="replace") as fh:
                    words = [ln.strip() for ln in fh if ln.strip() and not ln.startswith("#")]
            except OSError:
                words = []
        else:
            words = wordlist.load_lines("subdomains.txt")
        resolver = resolver or make_resolver(timeout=3.0)
        wildcard_ips = await detect_wildcard(domain, resolver)
        if log:
            log(f"  wildcard DNS: {'ya (' + ', '.join(sorted(wildcard_ips)) + ')' if wildcard_ips else 'tidak terdeteksi'}")
        brute_found = await brute_force(domain, words, resolver=resolver, concurrency=concurrency,
                                        wildcard_ips=wildcard_ips, log=log)
        for item in brute_found:
            entry = hostnames.setdefault(item["host"], {"host": item["host"], "ips": [], "sources": []})
            entry["ips"] = item["ips"]
            entry["sources"].append("brute")
    return {
        "domain": domain,
        "subdomains": sorted(hostnames.values(), key=lambda x: x["host"]),
        "wildcard_ips": sorted(wildcard_ips),
        "sources": {k: len(v) for k, v in sources_map.items()},
    }
