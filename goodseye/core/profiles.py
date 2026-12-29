"""Definisi scan profile Goods Eye (setara scan profile YAML).

Setiap profil menentukan tahapan pipeline yang dijalankan engine. Profil bisa
ditambah/diubah di sini; CLI, API, dan UI membaca daftar yang sama.
"""
from __future__ import annotations

import copy
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "recon-fast": {
        "name": "recon-fast",
        "label": "Recon Cepat",
        "description": "DNS, RDAP/WHOIS, enumerasi subdomain pasif + brute-force ringan, deteksi takeover, Wayback, robots.txt/sitemap, dan fingerprint awal.",
        "target": "domain / URL",
        "needs_scope": True,
        "steps": ["dns", "whois", "subdomains", "takeover", "wayback", "probe", "robots"],
        "defaults": {
            "subdomain_concurrency": 30,
            "takeover_limit": 30,
            "wayback_limit": 200,
            "max_sitemap_urls": 150,
        },
    },
    "network-top1000": {
        "name": "network-top1000",
        "label": "Network Top-1000",
        "description": "TCP connect scan top-1000 port (bisa dioverride), banner grabbing, inspeksi TLS, dan pemeriksaan eksposur layanan read-only.",
        "target": "host / IP",
        "needs_scope": True,
        "steps": ["ports"],
        "defaults": {
            "ports": "top1000",
            "max_banners": 25,
            "default_creds": False,
        },
    },
    "web-full": {
        "name": "web-full",
        "label": "Web Full",
        "description": "Fingerprint stack, crawl, content discovery sesuai teknologi, vhost, analisis JS/source map, GraphQL, template YAML, vuln pasif + aktif non-destruktif, dan pemeriksaan spesifik bahasa.",
        "target": "URL (http/https)",
        "needs_scope": True,
        "steps": ["probe", "passive", "crawl", "discover", "vhost", "js", "graphql", "templates", "active", "lang"],
        "defaults": {
            "check_tls": True,
            "check_files": True,
            "check_cors": True,
            "time_based": True,
            "recurse_depth": 0,
            "allow_intrusive": False,
        },
    },
    "bugbounty-default": {
        "name": "bugbounty-default",
        "label": "Bug Bounty Default",
        "description": "Pipeline lengkap: recon (DNS/WHOIS/subdomain/takeover/Wayback) → network → web enumeration → API/GraphQL → template → vuln aktif + blind OOB → language checks → JWT.",
        "target": "domain / URL",
        "needs_scope": True,
        "steps": [
            "dns", "whois", "subdomains", "takeover", "wayback", "ports",
            "probe", "robots", "passive", "crawl", "discover", "vhost", "js",
            "graphql", "api", "templates", "active", "blind", "lang", "jwt",
        ],
        "defaults": {
            "blind": True,
            "oob_wait": 8.0,
            "time_based": True,
            "allow_intrusive": False,
            "max_banners": 25,
            "default_creds": False,
        },
    },
    "api-full": {
        "name": "api-full",
        "label": "API Full",
        "description": "Fokus API: OpenAPI/Swagger (auto-deteksi atau --spec), GraphQL introspection + fuzz ringan, hidden parameter, content-type switching, JS endpoint, template API, dan active checks non-destruktif.",
        "target": "URL API (http/https)",
        "needs_scope": True,
        "steps": ["probe", "passive", "crawl", "js", "api", "graphql", "templates", "active", "lang", "jwt"],
        "defaults": {
            "hidden_params": True,
            "content_types": True,
            "allow_write": False,
            "time_based": False,
            "allow_intrusive": False,
        },
    },
    "nik-scan": {
        "name": "nik-scan",
        "label": "NIK Scan (Offline)",
        "description": "Analisis struktur NIK 16 digit secara offline: kode wilayah Kemendagri, tanggal lahir, jenis kelamin, usia, dan label nama dari input pengguna. Tidak melakukan lookup nama pemilik NIK.",
        "target": "nomor NIK (batch)",
        "needs_scope": False,
        "offline": True,
        "steps": ["nik"],
        "defaults": {},
    },
}

DEFAULT_PROFILE = "bugbounty-default"


def list_profiles(*, include_nik: bool = True) -> list[dict[str, Any]]:
    """Daftar profil untuk CLI/UI/API (tanpa step internal yang terlalu detail? tetap disertakan)."""
    out: list[dict[str, Any]] = []
    for name, prof in PROFILES.items():
        if not include_nik and name == "nik-scan":
            continue
        out.append({
            "name": name,
            "label": prof["label"],
            "description": prof["description"],
            "target": prof["target"],
            "needs_scope": bool(prof.get("needs_scope", True)),
            "offline": bool(prof.get("offline", False)),
            "steps": list(prof["steps"]),
            "defaults": copy.deepcopy(prof.get("defaults") or {}),
        })
    return out


def profile_names(*, include_nik: bool = True) -> list[str]:
    return [p["name"] for p in list_profiles(include_nik=include_nik)]


def get_profile(name: str) -> dict[str, Any] | None:
    prof = PROFILES.get((name or "").strip().lower())
    if not prof:
        return None
    out = copy.deepcopy(prof)
    return out


def is_valid_profile(name: str) -> bool:
    return (name or "").strip().lower() in PROFILES


def describe_profiles_text() -> str:
    lines = []
    for p in list_profiles():
        lines.append(f"{p['name']:<20} {p['target']:<20} {p['description']}")
    return "\n".join(lines)
