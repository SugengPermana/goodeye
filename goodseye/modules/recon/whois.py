"""WHOIS via RDAP (rdap.org) — domain & IP."""
from __future__ import annotations

from typing import Any

from ...core.http import HttpClient


def _vcard_fn(entity: dict) -> str:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                return str(item[3])
    return ""


def parse_rdap(data: dict[str, Any], target: str = "") -> dict[str, Any]:
    events: dict[str, str] = {}
    for ev in data.get("events") or []:
        if isinstance(ev, dict) and ev.get("eventAction"):
            events[str(ev["eventAction"])] = str(ev.get("eventDate") or "")
    registrar = ""
    for ent in data.get("entities") or []:
        if not isinstance(ent, dict):
            continue
        roles = [str(r).lower() for r in ent.get("roles") or []]
        if "registrar" in roles:
            registrar = _vcard_fn(ent) or str(ent.get("handle") or "")
            break
    nameservers = []
    for ns in data.get("nameservers") or []:
        if isinstance(ns, dict) and ns.get("ldhName"):
            nameservers.append(str(ns["ldhName"]).lower())
    return {
        "target": target,
        "handle": data.get("handle") or "",
        "name": data.get("ldhName") or data.get("name") or target,
        "status": data.get("status") or [],
        "registrar": registrar,
        "nameservers": nameservers,
        "events": events,
        "registration": events.get("registration", ""),
        "expiration": events.get("expiration", ""),
        "last_changed": events.get("last changed", ""),
    }


async def rdap_lookup(target: str, client: HttpClient) -> dict[str, Any]:
    """Lookup RDAP; return dict dengan kunci 'error' bila gagal."""
    import ipaddress

    target = (target or "").strip()
    try:
        ipaddress.ip_address(target)
        url = f"https://rdap.org/ip/{target}"
    except ValueError:
        url = f"https://rdap.org/domain/{target.strip().lower().rstrip('.')}"
    try:
        resp = await client.get(url, follow_redirects=True, headers={"Accept": "application/rdap+json"},
                                allow_out_of_scope=True)
    except Exception as exc:
        return {"target": target, "error": f"RDAP request gagal: {exc}"}
    if resp.status_code != 200:
        return {"target": target, "error": f"RDAP tidak tersedia (HTTP {resp.status_code})"}
    try:
        data = resp.json()
    except ValueError:
        return {"target": target, "error": "respons RDAP bukan JSON"}
    result = parse_rdap(data if isinstance(data, dict) else {}, target)
    result["url"] = str(resp.url)
    return result


async def whois_assets(target: str, client: HttpClient) -> tuple[dict[str, Any], list[dict]]:
    info = await rdap_lookup(target, client)
    assets: list[dict] = []
    if info.get("error"):
        return info, assets
    assets.append({"kind": "whois", "value": info.get("name") or target,
                   "meta": {"registrar": info.get("registrar"), "registration": info.get("registration"), "expiration": info.get("expiration")}})
    for ns in info.get("nameservers", []):
        assets.append({"kind": "nameserver", "value": ns, "meta": {"source": "rdap"}})
    return info, assets
