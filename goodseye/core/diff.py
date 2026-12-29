"""Snapshot aset & diff engine untuk monitoring perubahan antar scan."""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable

from .. import db

IGNORED_KINDS = {"nik"}
_VOLATILE_KEYS = {"source", "checked_at", "timestamp", "found_at", "scanned_at"}

ADDED_SEVERITY = {
    "subdomain": "low",
    "port": "medium",
    "http": "medium",
    "endpoint": "low",
    "url": "info",
    "js": "info",
    "param": "info",
    "vhost": "low",
    "secret": "high",
    "bucket": "high",
    "tls": "low",
    "tech": "info",
    "dns": "info",
}
REMOVED_SEVERITY = {
    "subdomain": "low",
    "port": "low",
    "http": "low",
    "bucket": "info",
    "secret": "medium",
    "default": "info",
}


def _clean_meta(meta: Any) -> dict:
    if not isinstance(meta, dict):
        return {}
    return {str(k): v for k, v in meta.items() if k not in _VOLATILE_KEYS}


def normalize_asset(raw: Any) -> dict | None:
    """Normalisasi asset menjadi {type, key, data} yang stabil untuk diff."""
    if not isinstance(raw, dict):
        return None
    kind = str(raw.get("kind") or "asset").strip().lower()
    value = str(raw.get("value") or "").strip()
    meta = _clean_meta(raw.get("meta"))
    if not value or kind in IGNORED_KINDS:
        return None

    if kind == "subdomain":
        v = value.lower().rstrip(".")
        return {"type": "subdomain", "key": f"subdomain:{v}", "data": {"value": v}}
    if kind == "port":
        host, sep, port = value.rpartition(":")
        if not sep:
            host, port = value, str(meta.get("port") or "")
        data = {
            "port": str(port),
            "service": str(meta.get("service") or ""),
            "banner": str(meta.get("banner") or "")[:200],
        }
        return {"type": "port", "key": f"port:{host}:{port}", "data": data}
    if kind in ("http", "web"):
        data = {k: meta.get(k) for k in ("status", "length", "title", "hash")}
        return {"type": "http", "key": f"http:{value}", "data": data}
    if kind == "tls":
        data = {k: meta.get(k) for k in ("issuer", "subject", "not_after", "sha256", "protocol")}
        return {"type": "tls", "key": f"tls:{value}", "data": data}
    if kind == "bucket":
        data = {
            "provider": meta.get("provider") or "",
            "status": meta.get("status"),
            "public": bool(meta.get("public")),
            "objects": meta.get("objects"),
        }
        return {"type": "bucket", "key": f"bucket:{value}", "data": data}
    if kind == "secret":
        data = {
            "secret_type": meta.get("secret_type") or meta.get("type") or "",
            "masked": meta.get("masked") or "",
            "location": meta.get("location") or "",
        }
        return {"type": "secret", "key": f"secret:{meta.get('secret_type') or meta.get('type') or 'secret'}:{meta.get('location') or value}", "data": data}
    # tipe generik (endpoint, js, vhost, param, dns, dsb.)
    data = dict(meta)
    data.setdefault("value", value)
    return {"type": kind, "key": f"{kind}:{value}", "data": data}


def _data_hash(data: Any) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def save_snapshot(scan_id: int, engagement: str, assets: Iterable[Any], conn=None) -> int:
    own = conn is None
    if own:
        conn = db.connect()
    try:
        conn.execute("DELETE FROM asset_snapshots WHERE scan_id = ?", (scan_id,))
        count = 0
        seen: set[str] = set()
        now = db.now_iso()
        for raw in assets:
            norm = normalize_asset(raw)
            if not norm or norm["key"] in seen:
                continue
            seen.add(norm["key"])
            conn.execute(
                "INSERT INTO asset_snapshots(scan_id, engagement, asset_key, asset_type, data_json, hash, created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    scan_id,
                    engagement or "",
                    norm["key"],
                    norm["type"],
                    json.dumps(norm["data"], ensure_ascii=False, default=str),
                    _data_hash(norm["data"]),
                    now,
                ),
            )
            count += 1
        if own:
            conn.commit()
        return count
    finally:
        if own:
            conn.close()


def load_snapshot(scan_id: int) -> dict[str, dict]:
    rows = db.query("SELECT * FROM asset_snapshots WHERE scan_id = ?", (scan_id,))
    out: dict[str, dict] = {}
    for r in rows:
        out[r["asset_key"]] = {
            "type": r["asset_type"],
            "key": r["asset_key"],
            "data": db.loads(r["data_json"], {}),
        }
    return out


def _added_change(item: dict) -> dict:
    atype = item["type"]
    sev = ADDED_SEVERITY.get(atype, "info")
    if atype == "bucket" and not item["data"].get("public"):
        sev = "medium"
    return {
        "change_type": f"new_{atype}",
        "asset_key": item["key"],
        "asset_type": atype,
        "old": None,
        "new": item["data"],
        "severity": sev,
    }


def _removed_change(item: dict) -> dict:
    atype = item["type"]
    return {
        "change_type": f"removed_{atype}",
        "asset_key": item["key"],
        "asset_type": atype,
        "old": item["data"],
        "new": None,
        "severity": REMOVED_SEVERITY.get(atype, "info"),
    }


def _changed_changes(old: dict, new: dict) -> list[dict]:
    atype = old["type"]
    od, nd = old["data"], new["data"]
    key = old["key"]
    changes: list[dict] = []

    def add(change_type: str, severity: str, detail: dict):
        changes.append({"change_type": change_type, "asset_key": key, "asset_type": atype, "old": od, "new": nd, "severity": severity, "detail": detail})

    if atype == "http":
        os_, ns = od.get("status"), nd.get("status")
        if os_ != ns:
            if str(os_) in ("401", "403", "404") and ns is not None and 200 <= int(ns) < 400:
                sev = "high"
            elif os_ is not None and ns is not None and (200 <= int(os_) < 400 or 200 <= int(ns) < 400):
                sev = "medium"
            else:
                sev = "low"
            add("http_status_changed", sev, {"from": os_, "to": ns})
        if od.get("title") != nd.get("title"):
            add("http_title_changed", "low", {"from": od.get("title"), "to": nd.get("title")})
        if od.get("hash") != nd.get("hash") or od.get("length") != nd.get("length"):
            # hanya laporkan content change jika status & title tidak berubah, atau tetap catat terpisah
            add("http_content_changed", "info", {"from_length": od.get("length"), "to_length": nd.get("length")})
        return changes
    if atype == "port":
        if od.get("service") != nd.get("service") or od.get("banner") != nd.get("banner"):
            add("service_changed", "medium", {"from_service": od.get("service"), "to_service": nd.get("service")})
        return changes
    if atype == "tls":
        diff_keys = [k for k in ("issuer", "subject", "not_after", "sha256") if od.get(k) != nd.get(k)]
        if diff_keys:
            add("tls_changed", "low", {"fields": diff_keys})
        return changes
    if atype == "bucket":
        if not od.get("public") and nd.get("public"):
            add("bucket_became_public", "high", {"objects": nd.get("objects")})
        elif od.get("status") != nd.get("status"):
            add("bucket_status_changed", "low", {"from": od.get("status"), "to": nd.get("status")})
        return changes
    if atype == "secret":
        add("secret_changed", "high", {"from": od.get("masked"), "to": nd.get("masked")})
        return changes
    # generik
    merged = {"from": od, "to": nd}
    add(f"{atype}_changed", "info", merged)
    return changes


def diff_dicts(old: dict[str, dict], new: dict[str, dict]) -> list[dict]:
    changes: list[dict] = []
    for key in sorted(set(old) | set(new)):
        o, n = old.get(key), new.get(key)
        if o is None and n is not None:
            changes.append(_added_change(n))
        elif n is None and o is not None:
            changes.append(_removed_change(o))
        elif o is not None and n is not None:
            if json.dumps(o["data"], sort_keys=True, default=str) != json.dumps(n["data"], sort_keys=True, default=str):
                changes.extend(_changed_changes(o, n))
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    changes.sort(key=lambda c: (order.get(c.get("severity", "info"), 4), c["asset_type"], c["asset_key"]))
    return changes


def diff_scans(from_scan: int, to_scan: int, engagement: str | None = None, save: bool = True) -> dict:
    """Bandingkan snapshot dua scan; (opsional) simpan ke asset_diffs."""
    if engagement is None:
        row = db.query_one("SELECT engagement FROM asset_snapshots WHERE scan_id = ? LIMIT 1", (to_scan,))
        engagement = (row or {}).get("engagement") or ""
    old = load_snapshot(from_scan)
    new = load_snapshot(to_scan)
    changes = diff_dicts(old, new)
    if save:
        conn = db.connect()
        try:
            conn.execute("DELETE FROM asset_diffs WHERE engagement = ? AND from_scan = ? AND to_scan = ?", (engagement, from_scan, to_scan))
            now = db.now_iso()
            for ch in changes:
                conn.execute(
                    "INSERT INTO asset_diffs(engagement, from_scan, to_scan, change_type, asset_key, old_json, new_json, severity, created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?)",
                    (
                        engagement,
                        from_scan,
                        to_scan,
                        ch["change_type"],
                        ch["asset_key"],
                        json.dumps(ch.get("old"), ensure_ascii=False, default=str) if ch.get("old") is not None else None,
                        json.dumps(ch.get("new"), ensure_ascii=False, default=str) if ch.get("new") is not None else None,
                        ch.get("severity", "info"),
                        now,
                    ),
                )
            conn.commit()
        finally:
            conn.close()
    summary: dict[str, int] = {}
    for ch in changes:
        summary[ch["severity"]] = summary.get(ch["severity"], 0) + 1
    return {
        "engagement": engagement,
        "from_scan": from_scan,
        "to_scan": to_scan,
        "changes": [dict(ch, message=describe_change(ch)) for ch in changes],
        "summary": summary,
        "total_old": len(old),
        "total_new": len(new),
    }


def describe_change(change: dict) -> str:
    ctype = change.get("change_type", "")
    key = change.get("asset_key", "")
    detail = change.get("detail") or {}
    new = change.get("new") or {}
    old = change.get("old") or {}
    if ctype.startswith("new_"):
        if ctype == "new_bucket" and new.get("public"):
            return f"Bucket publik baru: {key}"
        if ctype == "new_secret":
            return f"Secret baru terdeteksi: {key}"
        return f"Aset baru ({change.get('asset_type', ctype[4:])}): {key}"
    if ctype.startswith("removed_"):
        return f"Aset hilang ({change.get('asset_type', ctype[8:])}): {key}"
    if ctype == "http_status_changed":
        return f"Status HTTP berubah {detail.get('from')} → {detail.get('to')} pada {key}"
    if ctype == "http_title_changed":
        return f"Title berubah pada {key}"
    if ctype == "http_content_changed":
        return f"Konten/length berubah pada {key}"
    if ctype == "service_changed":
        return f"Service/banner berubah pada {key}"
    if ctype == "tls_changed":
        return f"Sertifikat TLS berubah pada {key} ({', '.join(detail.get('fields', []))})"
    if ctype == "bucket_became_public":
        return f"Bucket menjadi publik: {key}"
    if ctype == "bucket_status_changed":
        return f"Status bucket berubah pada {key}"
    if ctype == "secret_changed":
        return f"Secret berubah pada {key}"
    return f"Perubahan pada {key}"


def latest_two_scans(engagement: str | None = None) -> tuple[int, int] | None:
    if engagement:
        rows = db.query("SELECT DISTINCT scan_id FROM asset_snapshots WHERE engagement = ? ORDER BY scan_id DESC LIMIT 2", (engagement,))
    else:
        rows = db.query("SELECT DISTINCT scan_id FROM asset_snapshots ORDER BY scan_id DESC LIMIT 2")
    ids = [int(r["scan_id"]) for r in rows]
    if len(ids) < 2:
        return None
    return ids[1], ids[0]


def list_stored_diffs(engagement: str | None = None, limit: int = 100) -> list[dict]:
    if engagement:
        rows = db.query("SELECT * FROM asset_diffs WHERE engagement = ? ORDER BY id DESC LIMIT ?", (engagement, int(limit)))
    else:
        rows = db.query("SELECT * FROM asset_diffs ORDER BY id DESC LIMIT ?", (int(limit),))
    out = []
    for r in rows:
        out.append({
            "id": r["id"],
            "engagement": r["engagement"],
            "from_scan": r["from_scan"],
            "to_scan": r["to_scan"],
            "change_type": r["change_type"],
            "asset_key": r["asset_key"],
            "old": db.loads(r["old_json"]),
            "new": db.loads(r["new_json"]),
            "severity": r["severity"],
            "created_at": r["created_at"],
        })
    return out
