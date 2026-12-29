"""Pengaturan dinamis berbasis DB: integrations (API key terenkripsi) & OOB."""
from __future__ import annotations

import copy
from typing import Any

from .. import crypto, db

DEFAULT_INTEGRATIONS: dict[str, str] = {
    "github_token": "",
    "shodan_api_key": "",
    "hibp_api_key": "",
    "censys_api_id": "",
    "censys_api_secret": "",
    "virustotal_api_key": "",
    "abuseipdb_api_key": "",
    "greynoise_api_key": "",
    "ipinfo_token": "",
    "dehashed_api_key": "",
    "dehashed_email": "",
    "leakcheck_api_key": "",
}

INTEGRATION_LABELS = {
    "github_token": "GitHub Token",
    "shodan_api_key": "Shodan API Key",
    "hibp_api_key": "Have I Been Pwned API Key",
    "censys_api_id": "Censys API ID",
    "censys_api_secret": "Censys API Secret",
    "virustotal_api_key": "VirusTotal API Key",
    "abuseipdb_api_key": "AbuseIPDB API Key",
    "greynoise_api_key": "GreyNoise API Key",
    "ipinfo_token": "IPinfo Token",
    "dehashed_api_key": "Dehashed API Key",
    "dehashed_email": "Dehashed Email",
    "leakcheck_api_key": "LeakCheck API Key",
}

OOB_KEYS = ("provider", "server", "self_hosted_url", "callback_base_url", "session_ttl_hours")


def get_integrations() -> dict[str, str]:
    token = db.query_one("SELECT value FROM settings WHERE key = 'integrations_enc'")
    data = copy.deepcopy(DEFAULT_INTEGRATIONS)
    if token and token.get("value"):
        try:
            stored = crypto.decrypt_json(token["value"])
            if isinstance(stored, dict):
                for k, v in stored.items():
                    if k in data and isinstance(v, str):
                        data[k] = v
        except Exception:
            pass
    # env var sebagai fallback (mis. GH_TOKEN)
    import os

    if not data.get("github_token"):
        data["github_token"] = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    return data


def set_integrations(updates: dict[str, str]) -> dict[str, str]:
    current = get_integrations()
    changed = False
    for key, value in (updates or {}).items():
        if key not in DEFAULT_INTEGRATIONS:
            continue
        # nilai kosong = hapus; string "•••" atau mengandung mask tidak menimpa
        if isinstance(value, str) and (value.startswith("•") or "…" in value):
            continue
        if current.get(key, "") != (value or ""):
            current[key] = value or ""
            changed = True
    if changed:
        db.set_setting("integrations_enc", crypto.encrypt_json(current))
    return current


def integration(key: str) -> str:
    return get_integrations().get(key, "")


def public_integrations() -> dict[str, dict[str, Any]]:
    data = get_integrations()
    out = {}
    for key, value in data.items():
        out[key] = {
            "label": INTEGRATION_LABELS.get(key, key),
            "configured": bool(value),
            "masked": crypto.mask(value, 4) if value else "",
        }
    return out


def get_oob_config() -> dict[str, Any]:
    cfg = db.get_setting("oob_config", {}) or {}
    from .. import config as app_config

    defaults = app_config.load_config().get("oob", {})
    merged = {**defaults, **{k: v for k, v in cfg.items() if k in OOB_KEYS}}
    return merged


def set_oob_config(updates: dict[str, Any]) -> dict[str, Any]:
    current = get_oob_config()
    for key, value in (updates or {}).items():
        if key in OOB_KEYS and value is not None:
            current[key] = value
    db.set_setting("oob_config", {k: current.get(k) for k in OOB_KEYS})
    return current
