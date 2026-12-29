"""Kanal notifikasi (Telegram, Discord, Slack, webhook, SMTP) untuk monitoring aset.

Konfigurasi kanal disimpan terenkripsi di tabel ``notification_channels``;
nilai rahasia (token/password/URL webhook) di-mask saat ditampilkan.
"""
from __future__ import annotations

import asyncio
import smtplib
from email.message import EmailMessage
from typing import Any

import httpx

from ... import crypto, db
from ...core.logger import get_logger
from ...core.redaction import redact_text

log = get_logger("alerts")

CHANNEL_TYPES: dict[str, dict[str, Any]] = {
    "telegram": {
        "label": "Telegram",
        "fields": ["bot_token", "chat_id"],
        "secret_fields": ["bot_token"],
    },
    "discord": {
        "label": "Discord",
        "fields": ["webhook_url"],
        "secret_fields": ["webhook_url"],
    },
    "slack": {
        "label": "Slack",
        "fields": ["webhook_url"],
        "secret_fields": ["webhook_url"],
    },
    "webhook": {
        "label": "Webhook generik",
        "fields": ["url"],
        "secret_fields": ["url", "secret"],
    },
    "smtp": {
        "label": "Email (SMTP)",
        "fields": ["host", "port", "username", "password", "from", "to", "tls"],
        "secret_fields": ["password"],
    },
}


# ---------------------------------------------------------------------------
# Konfigurasi kanal
# ---------------------------------------------------------------------------
def _mask_config(ctype: str, config: dict[str, Any]) -> dict[str, Any]:
    spec = CHANNEL_TYPES.get(ctype, {"secret_fields": []})
    out: dict[str, Any] = {}
    for key, value in (config or {}).items():
        if key in spec.get("secret_fields", []) and isinstance(value, str) and value:
            out[key] = crypto.mask(value, 4)
        elif key == "headers" and isinstance(value, dict):
            out[key] = {k: ("***" if any(s in k.lower() for s in ("auth", "token", "key", "cookie")) else v) for k, v in value.items()}
        else:
            out[key] = value
    return out


def normalize_config(ctype: str, config: dict[str, Any]) -> dict[str, Any]:
    """Validasi ringan + koersi tipe untuk konfigurasi kanal."""
    ctype = (ctype or "").strip().lower()
    if ctype not in CHANNEL_TYPES:
        raise ValueError(f"tipe kanal tidak dikenal: {ctype!r} (pilih: {', '.join(CHANNEL_TYPES)})")
    cfg = dict(config or {})
    if ctype == "smtp":
        cfg["port"] = int(cfg.get("port") or 587)
        cfg["tls"] = bool(cfg.get("tls", cfg["port"] != 25))
        for key in ("host", "from", "to"):
            if not str(cfg.get(key) or "").strip():
                raise ValueError(f"smtp membutuhkan field '{key}'")
    elif ctype == "telegram":
        for key in ("bot_token", "chat_id"):
            if not str(cfg.get(key) or "").strip():
                raise ValueError(f"telegram membutuhkan field '{key}'")
    elif ctype in ("discord", "slack"):
        url = str(cfg.get("webhook_url") or cfg.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"{ctype} membutuhkan webhook_url http(s)")
        cfg = {**cfg, "webhook_url": url}
    elif ctype == "webhook":
        url = str(cfg.get("url") or "").strip()
        if not url.startswith(("http://", "https://")):
            raise ValueError("webhook membutuhkan field 'url' http(s)")
        cfg["url"] = url
    return cfg


def _row_public(row: dict[str, Any]) -> dict[str, Any]:
    try:
        cfg = crypto.decrypt_json(row.get("config_enc") or "") or {}
    except Exception:  # noqa: BLE001
        cfg = {}
    return {
        "id": row["id"],
        "type": row["type"],
        "name": row.get("name") or row["type"],
        "enabled": bool(row.get("enabled")),
        "config": _mask_config(row["type"], cfg),
        "configured": bool(cfg),
    }


def list_channels(*, public: bool = True) -> list[dict[str, Any]]:
    rows = db.query("SELECT * FROM notification_channels ORDER BY id")
    if public:
        return [_row_public(r) for r in rows]
    out = []
    for r in rows:
        try:
            cfg = crypto.decrypt_json(r.get("config_enc") or "") or {}
        except Exception:  # noqa: BLE001
            cfg = {}
        out.append({"id": r["id"], "type": r["type"], "name": r.get("name") or r["type"],
                    "enabled": bool(r.get("enabled")), "config": cfg})
    return out


def get_channel(channel_id: int, *, decrypt: bool = True) -> dict[str, Any] | None:
    row = db.query_one("SELECT * FROM notification_channels WHERE id = ?", (int(channel_id),))
    if not row:
        return None
    if not decrypt:
        return _row_public(row)
    try:
        cfg = crypto.decrypt_json(row.get("config_enc") or "") or {}
    except Exception:  # noqa: BLE001
        cfg = {}
    return {"id": row["id"], "type": row["type"], "name": row.get("name") or row["type"],
            "enabled": bool(row.get("enabled")), "config": cfg}


def save_channel(ctype: str, name: str, config: dict[str, Any], *, enabled: bool = True,
                 channel_id: int | None = None) -> int:
    """Buat/perbarui kanal notifikasi. Nilai rahasia yang di-mask diabaikan saat update."""
    ctype = (ctype or "").strip().lower()
    cfg = dict(config or {})
    if channel_id is not None:
        existing = get_channel(channel_id)
        if existing is None:
            raise ValueError("kanal tidak ditemukan")
        # pertahankan nilai rahasia lama bila UI mengirim balik nilai masked
        merged = dict(existing["config"])
        for key, value in cfg.items():
            if key == "headers" and isinstance(value, dict):
                # Header sensitif dikirim UI sebagai "***"; pertahankan nilai lama.
                old_headers = dict(merged.get("headers") or {}) if isinstance(merged.get("headers"), dict) else {}
                for hk, hv in value.items():
                    if isinstance(hv, str) and (hv == "***" or hv.startswith("•") or "…" in hv):
                        continue
                    old_headers[hk] = hv
                merged["headers"] = old_headers
                continue
            if isinstance(value, str) and (value.startswith("•") or "…" in value or value == "***"):
                continue
            merged[key] = value
        cfg = merged
    cfg = normalize_config(ctype, cfg)
    enc = crypto.encrypt_json(cfg)
    if channel_id is not None:
        db.execute(
            "UPDATE notification_channels SET type=?, name=?, config_enc=?, enabled=? WHERE id=?",
            (ctype, name or ctype, enc, 1 if enabled else 0, int(channel_id)),
        )
        return int(channel_id)
    return db.execute(
        "INSERT INTO notification_channels(type, name, config_enc, enabled) VALUES(?,?,?,?)",
        (ctype, name or ctype, enc, 1 if enabled else 0),
    )


def delete_channel(channel_id: int) -> bool:
    cur = db.connect()
    try:
        n = cur.execute("DELETE FROM notification_channels WHERE id = ?", (int(channel_id),)).rowcount
        cur.commit()
        return bool(n)
    finally:
        cur.close()


def set_channel_enabled(channel_id: int, enabled: bool) -> bool:
    cur = db.connect()
    try:
        n = cur.execute("UPDATE notification_channels SET enabled=? WHERE id=?", (1 if enabled else 0, int(channel_id))).rowcount
        cur.commit()
        return bool(n)
    finally:
        cur.close()


# ---------------------------------------------------------------------------
# Format pesan
# ---------------------------------------------------------------------------
def format_alert(title: str, lines: list[str]) -> str:
    body = "\n".join(lines)
    text = f"{title}\n\n{body}" if body else title
    text = redact_text(text, 3800)
    return f"{text}\n\n— Goods Eye · Developed by Geng"


# ---------------------------------------------------------------------------
# Pengiriman
# ---------------------------------------------------------------------------
async def _post_json(url: str, payload: dict[str, Any], *, headers: dict[str, str] | None = None,
                     transport: Any = None, timeout: float = 15.0) -> dict[str, Any]:
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport) as client:
            resp = await client.post(url, json=payload, headers=headers or {})
        ok = 200 <= resp.status_code < 300
        return {"ok": ok, "status": resp.status_code, "error": "" if ok else redact_text(resp.text[:200], 200)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": redact_text(str(exc), 200)}


def _send_smtp(cfg: dict[str, Any], subject: str, text: str, timeout: float = 20.0) -> dict[str, Any]:
    host = str(cfg.get("host") or "")
    port = int(cfg.get("port") or 587)
    sender = str(cfg.get("from") or cfg.get("username") or "")
    recipients = [r.strip() for r in str(cfg.get("to") or "").replace(";", ",").split(",") if r.strip()]
    msg = EmailMessage()
    msg["Subject"] = subject[:200]
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg.set_content(text)
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout) as smtp:
                if cfg.get("username"):
                    smtp.login(str(cfg["username"]), str(cfg.get("password") or ""))
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as smtp:
                smtp.ehlo()
                if bool(cfg.get("tls", True)):
                    smtp.starttls()
                    smtp.ehlo()
                if cfg.get("username"):
                    smtp.login(str(cfg["username"]), str(cfg.get("password") or ""))
                smtp.send_message(msg)
        return {"ok": True, "status": 250, "error": ""}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": 0, "error": redact_text(str(exc), 200)}


async def send_channel(channel: dict[str, Any], text: str, *, subject: str = "[Goods Eye] Alert",
                       transport: Any = None, timeout: float = 15.0) -> dict[str, Any]:
    """Kirim satu pesan ke satu kanal (dict dengan ``type`` & ``config``)."""
    ctype = str(channel.get("type") or "").lower()
    cfg = channel.get("config") or {}
    result: dict[str, Any]
    if ctype == "telegram":
        url = f"https://api.telegram.org/bot{cfg.get('bot_token', '')}/sendMessage"
        result = await _post_json(url, {
            "chat_id": cfg.get("chat_id"), "text": text[:4090], "disable_web_page_preview": True,
        }, transport=transport, timeout=timeout)
    elif ctype == "discord":
        payload: dict[str, Any] = {"content": text[:1990], "username": "Goods Eye"}
        if cfg.get("thread_id"):
            payload["thread_name"] = str(cfg["thread_id"])
        result = await _post_json(str(cfg.get("webhook_url") or ""), payload, transport=transport, timeout=timeout)
    elif ctype == "slack":
        result = await _post_json(str(cfg.get("webhook_url") or ""), {"text": text[:3900]}, transport=transport, timeout=timeout)
    elif ctype == "webhook":
        headers = {str(k): str(v) for k, v in (cfg.get("headers") or {}).items()}
        headers.setdefault("Content-Type", "application/json")
        headers.setdefault("User-Agent", "GoodsEye/2.0")
        if cfg.get("secret"):
            headers["X-GoodsEye-Secret"] = str(cfg["secret"])
        result = await _post_json(str(cfg.get("url") or ""), {
            "source": "goodseye", "subject": subject, "text": text, "timestamp": db.now_iso(),
        }, headers=headers, transport=transport, timeout=timeout)
    elif ctype == "smtp":
        result = await asyncio.to_thread(_send_smtp, cfg, subject, text, timeout)
    else:
        result = {"ok": False, "status": 0, "error": f"tipe kanal tidak dikenal: {ctype}"}
    result["type"] = ctype
    result["name"] = channel.get("name") or ctype
    result["channel_id"] = channel.get("id")
    if not result.get("ok"):
        log.warning("gagal kirim alert ke %s (%s): %s", result["name"], ctype, result.get("error"))
    return result


def _select_channels(refs: list[str] | None = None, *, transport: Any = None) -> list[dict[str, Any]]:
    """Pilih kanal berdasarkan referensi (id/nama/tipe) atau semua yang aktif."""
    all_channels = [c for c in list_channels(public=False) if c.get("enabled")]
    if not refs:
        return all_channels
    wanted = {str(r).strip().lower() for r in refs if str(r).strip()}
    if not wanted:
        return all_channels
    out: list[dict[str, Any]] = []
    for ch in all_channels:
        if str(ch["id"]) in wanted or str(ch.get("name") or "").lower() in wanted or str(ch["type"]).lower() in wanted:
            out.append(ch)
    return out


async def send_alert(text: str, *, subject: str = "[Goods Eye] Alert", channels: list[str] | None = None,
                     transport: Any = None) -> list[dict[str, Any]]:
    """Kirim alert ke kanal terpilih (atau semua kanal aktif bila ``channels`` kosong)."""
    results: list[dict[str, Any]] = []
    for ch in _select_channels(channels):
        results.append(await send_channel(ch, text, subject=subject, transport=transport))
    return results


async def test_channel(channel_id: int, *, transport: Any = None) -> dict[str, Any]:
    ch = get_channel(channel_id)
    if not ch:
        return {"ok": False, "error": "kanal tidak ditemukan"}
    text = format_alert("[Goods Eye] Tes notifikasi", [
        f"Kanal: {ch['name']} ({ch['type']})",
        "Jika Anda menerima pesan ini, konfigurasi notifikasi monitor sudah benar.",
    ])
    return await send_channel(ch, text, subject="[Goods Eye] Tes notifikasi", transport=transport)
