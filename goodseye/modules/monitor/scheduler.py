"""Monitor aset terjadwal: CRUD monitor, eksekusi scan, diff, dan alert.

Tidak ada daemon scheduler di Goods Eye: monitor dipicu lewat CLI
(``goodseye monitor run-due``) dari cron/systemd timer/Termux job, atau manual
lewat ``goodseye monitor run <id>``.
"""
from __future__ import annotations

import asyncio
import re
from datetime import timedelta
from typing import Any

from ... import db
from ...core import diff as diff_mod
from ...core.findings import list_findings, severity_at_least, severity_rank
from ...core.jobs import manager
from ...core.logger import audit, get_logger
from . import alerts

log = get_logger("monitor")

MIN_INTERVAL_SECONDS = 30
DEFAULT_INTERVAL = "24h"
DEFAULT_PROFILE = "bugbounty-default"
DEFAULT_SEVERITY = "medium"

_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_INTERVAL_TOKEN = re.compile(r"(\d+)\s*([smhdw])", re.IGNORECASE)
_ALIASES = {
    "hourly": "1h", "daily": "24h", "weekly": "7d", "everyhour": "1h",
    "harian": "24h", "mingguan": "7d", "jam": "1h",
}

# State scheduler in-process (untuk status di UI)
_STATE: dict[str, Any] = {
    "task": None,
    "interval": 60.0,
    "started_at": None,
    "last_tick": None,
    "ticks": 0,
    "last_error": "",
    "last_results": [],
}


# ---------------------------------------------------------------------------
# Interval
# ---------------------------------------------------------------------------
def parse_interval(value: str | int | None) -> int:
    """Ubah '24h', '7d', '1d12h', '30m', angka detik → detik (min 30)."""
    if value is None or value == "":
        return parse_interval(DEFAULT_INTERVAL)
    if isinstance(value, (int, float)):
        seconds = int(value)
    else:
        s = str(value).strip().lower().replace(" ", "")
        if s in _ALIASES:
            s = _ALIASES[s]
        if s.isdigit():
            seconds = int(s)
        else:
            tokens = _INTERVAL_TOKEN.findall(s)
            if not tokens or "".join(f"{n}{u}" for n, u in tokens) != s:
                raise ValueError(f"interval tidak valid: {value!r} (contoh: 30m, 6h, 24h, 7d)")
            seconds = sum(int(n) * _UNIT_SECONDS[u.lower()] for n, u in tokens)
    if seconds < MIN_INTERVAL_SECONDS:
        raise ValueError(f"interval minimal {MIN_INTERVAL_SECONDS} detik")
    return seconds


def format_interval(seconds: int) -> str:
    seconds = int(seconds or 0)
    for unit, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60)):
        if seconds >= size and seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def _parse_channels(raw: str | list[str] | None) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw).split(",") if x.strip()]


# ---------------------------------------------------------------------------
# CRUD monitor
# ---------------------------------------------------------------------------
def _row_public(row: dict[str, Any]) -> dict[str, Any]:
    out = dict(row)
    out["enabled"] = bool(row.get("enabled"))
    out["channels_list"] = _parse_channels(row.get("channels"))
    out["interval"] = format_interval(int(row.get("interval_seconds") or 0))
    return out


def list_monitors() -> list[dict[str, Any]]:
    return [_row_public(r) for r in db.query("SELECT * FROM monitors ORDER BY id")]


def get_monitor(monitor_id: int) -> dict[str, Any] | None:
    row = db.query_one("SELECT * FROM monitors WHERE id = ?", (int(monitor_id),))
    return _row_public(row) if row else None


def add_monitor(
    engagement: str,
    *,
    target: str | None = None,
    profile: str = DEFAULT_PROFILE,
    interval: str | int | None = DEFAULT_INTERVAL,
    notify_severity: str = DEFAULT_SEVERITY,
    channels: str | list[str] | None = "",
    enabled: bool = True,
) -> int:
    engagement = (engagement or "").strip()
    if not engagement:
        raise ValueError("engagement wajib diisi")
    seconds = parse_interval(interval)
    now = db.utcnow()
    next_run = (now + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ") if enabled else None
    ch = ",".join(_parse_channels(channels))
    return db.execute(
        "INSERT INTO monitors(engagement, profile, target, interval_seconds, notify_severity, channels, enabled, next_run, created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (
            engagement, (profile or DEFAULT_PROFILE).strip(), (target or engagement).strip(),
            seconds, (notify_severity or DEFAULT_SEVERITY).strip().lower(), ch, 1 if enabled else 0,
            next_run, now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ),
    )


def remove_monitor(monitor_id: int) -> bool:
    cur = db.connect()
    try:
        n = cur.execute("DELETE FROM monitors WHERE id = ?", (int(monitor_id),)).rowcount
        cur.commit()
        return bool(n)
    finally:
        cur.close()


def set_monitor_enabled(monitor_id: int, enabled: bool) -> bool:
    monitor = get_monitor(monitor_id)
    if not monitor:
        return False
    next_run = None
    if enabled:
        next_run = (db.utcnow() + timedelta(seconds=int(monitor["interval_seconds"]))).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute("UPDATE monitors SET enabled = ?, next_run = ? WHERE id = ?", (1 if enabled else 0, next_run, int(monitor_id)))
    return True


def update_monitor(monitor_id: int, *, interval: str | int | None = None, notify_severity: str | None = None,
                   channels: str | list[str] | None = None, profile: str | None = None,
                   target: str | None = None) -> dict[str, Any] | None:
    monitor = get_monitor(monitor_id)
    if not monitor:
        return None
    sets: list[str] = []
    params: list[Any] = []
    if interval is not None:
        secs = parse_interval(interval)
        sets.append("interval_seconds = ?")
        params.append(secs)
        if monitor["enabled"]:
            sets.append("next_run = ?")
            params.append((db.utcnow() + timedelta(seconds=secs)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    if notify_severity is not None:
        sets.append("notify_severity = ?")
        params.append(notify_severity.strip().lower())
    if channels is not None:
        sets.append("channels = ?")
        params.append(",".join(_parse_channels(channels)))
    if profile:
        sets.append("profile = ?")
        params.append(profile.strip())
    if target:
        sets.append("target = ?")
        params.append(target.strip())
    if not sets:
        return monitor
    params.append(int(monitor_id))
    db.execute(f"UPDATE monitors SET {', '.join(sets)} WHERE id = ?", params)
    return get_monitor(monitor_id)


# ---------------------------------------------------------------------------
# Eksekusi monitor
# ---------------------------------------------------------------------------
def _previous_snapshot_scan(engagement: str) -> int | None:
    if not engagement:
        return None
    row = db.query_one(
        "SELECT scan_id FROM asset_snapshots WHERE engagement = ? ORDER BY scan_id DESC LIMIT 1",
        (engagement,),
    )
    return int(row["scan_id"]) if row else None


def _build_monitor_alert(monitor: dict[str, Any], scan_id: int, findings: list[dict[str, Any]],
                         diff_result: dict[str, Any] | None, *, failed: str = "") -> tuple[str, str]:
    sev = monitor.get("notify_severity") or DEFAULT_SEVERITY
    title = f"[Goods Eye] Monitor {monitor['engagement']}"
    lines: list[str] = [
        f"Monitor #{monitor['id']} · engagement: {monitor['engagement']}",
        f"Target: {monitor.get('target') or monitor['engagement']} · profile: {monitor.get('profile')}",
        f"Scan: #{scan_id} · ambang severity: {sev}",
    ]
    if failed:
        lines.append(f"Status: GAGAL — {failed}")
        return f"{title} — scan gagal", alerts.format_alert(f"{title} — scan gagal", lines)
    if findings:
        lines.append(f"Temuan >= {sev}: {len(findings)}")
        for f in findings[:15]:
            lines.append(f"  [{str(f.get('severity', '')).upper()}] {f.get('name')} — {f.get('target') or ''}")
        if len(findings) > 15:
            lines.append(f"  … dan {len(findings) - 15} temuan lain")
    if diff_result:
        changes = diff_result.get("changes") or []
        relevant = [c for c in changes if severity_at_least(c.get("severity", "info"), sev)]
        if relevant:
            lines.append(f"Perubahan aset >= {sev}: {len(relevant)} (dari {len(changes)} total perubahan)")
            for c in relevant[:15]:
                lines.append(f"  [{str(c.get('severity', 'info')).upper()}] {c.get('message') or c.get('asset_key')}")
            if len(relevant) > 15:
                lines.append(f"  … dan {len(relevant) - 15} perubahan lain")
    subject_bits: list[str] = []
    if findings:
        subject_bits.append(f"{len(findings)} temuan")
    if diff_result:
        rel_n = len([c for c in diff_result.get("changes") or [] if severity_at_least(c.get("severity", "info"), sev)])
        if rel_n:
            subject_bits.append(f"{rel_n} perubahan aset")
    subject = f"{title} — {', '.join(subject_bits) or 'tanpa perubahan signifikan'}"
    return subject, alerts.format_alert(subject, lines)


async def run_monitor(
    monitor_id: int,
    *,
    notify: bool = True,
    transport: Any = None,
    wait_timeout: float = 1800.0,
    log_fn: Any = None,
) -> dict[str, Any]:
    """Jalankan satu monitor: submit scan → tunggu selesai → diff → alert."""
    monitor = get_monitor(monitor_id)
    if not monitor:
        return {"monitor_id": int(monitor_id), "error": "monitor tidak ditemukan", "alerts": []}
    engagement = monitor["engagement"]
    target = monitor.get("target") or engagement
    profile = monitor.get("profile") or DEFAULT_PROFILE
    threshold = monitor.get("notify_severity") or DEFAULT_SEVERITY
    prev_scan = _previous_snapshot_scan(engagement)

    job = await manager.submit(
        kind="scan", target=target, profile=profile, engagement=engagement,
        user_id=None, options={"source": "monitor", "monitor_id": int(monitor_id)},
    )
    if job.task is not None:
        try:
            await asyncio.wait_for(asyncio.shield(job.task), timeout=wait_timeout)
        except asyncio.TimeoutError:
            await manager.cancel(job.id)
            job.error = job.error or "monitor timeout"
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            job.error = job.error or f"{type(exc).__name__}: {exc}"

    status = job.status
    scan_id = job.id
    diff_result: dict[str, Any] | None = None
    if status == "done" and prev_scan and prev_scan != scan_id:
        try:
            has_snapshot = db.query_one("SELECT 1 AS x FROM asset_snapshots WHERE scan_id = ? LIMIT 1", (scan_id,))
            if has_snapshot:
                diff_result = diff_mod.diff_scans(prev_scan, scan_id, engagement=engagement, save=True)
        except Exception as exc:  # noqa: BLE001
            log.warning("diff monitor %s gagal: %s", monitor_id, exc)

    qualifying: list[dict[str, Any]] = []
    if status == "done":
        try:
            qualifying = [f for f in list_findings(scan_id=scan_id, limit=2000)
                          if severity_at_least(f.get("severity"), threshold)]
        except Exception as exc:  # noqa: BLE001
            log.warning("gagal memuat findings monitor %s: %s", monitor_id, exc)

    diff_relevant = 0
    if diff_result:
        diff_relevant = len([c for c in diff_result.get("changes") or []
                             if severity_at_least(c.get("severity", "info"), threshold)])

    alert_results: list[dict[str, Any]] = []
    subject = ""
    should_alert = bool(notify) and (status == "failed" or qualifying or diff_relevant)
    if should_alert:
        subject, text = _build_monitor_alert(
            monitor, scan_id, qualifying, diff_result,
            failed=(job.error or status) if status == "failed" else "",
        )
        try:
            alert_results = await alerts.send_alert(
                text, subject=subject, channels=monitor.get("channels_list") or None, transport=transport,
            )
        except Exception as exc:  # noqa: BLE001
            log.warning("gagal mengirim alert monitor %s: %s", monitor_id, exc)
            alert_results = [{"ok": False, "error": str(exc)[:200]}]

    finished = db.utcnow()
    next_run = None
    if monitor.get("enabled"):
        next_run = (finished + timedelta(seconds=int(monitor["interval_seconds"]))).strftime("%Y-%m-%dT%H:%M:%SZ")
    db.execute(
        "UPDATE monitors SET last_run = ?, next_run = ? WHERE id = ?",
        (finished.strftime("%Y-%m-%dT%H:%M:%SZ"), next_run, int(monitor_id)),
    )
    try:
        audit(None, "monitor_run", f"monitor={monitor_id} scan={scan_id} status={status} alerts={len(alert_results)}")
    except Exception:  # noqa: BLE001
        pass
    result = {
        "monitor_id": int(monitor_id),
        "engagement": engagement,
        "scan_id": scan_id,
        "status": status,
        "error": job.error or "",
        "previous_scan": prev_scan,
        "findings_alerted": len(qualifying),
        "diff_changes": len(diff_result.get("changes") or []) if diff_result else 0,
        "diff_relevant": diff_relevant,
        "diff": diff_result,
        "alerts": alert_results,
        "subject": subject,
        "threshold": threshold,
    }
    if log_fn:
        log_fn(f"monitor #{monitor_id}: scan #{scan_id} {status}, {len(qualifying)} temuan, "
               f"{diff_relevant} perubahan aset, {len(alert_results)} alert terkirim")
    return result


async def run_due_monitors(*, now: str | None = None, limit: int = 10, notify: bool = True,
                           transport: Any = None, wait_timeout: float = 1800.0,
                           log_fn: Any = None) -> list[dict[str, Any]]:
    """Jalankan semua monitor yang sudah jatuh tempo."""
    now_iso = now or db.now_iso()
    rows = db.query(
        "SELECT id FROM monitors WHERE enabled = 1 AND (next_run IS NULL OR next_run <= ?) "
        "ORDER BY COALESCE(next_run, '') ASC, id ASC LIMIT ?",
        (now_iso, int(limit)),
    )
    results: list[dict[str, Any]] = []
    for row in rows:
        try:
            results.append(await run_monitor(row["id"], notify=notify, transport=transport,
                                             wait_timeout=wait_timeout, log_fn=log_fn))
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            log.error("monitor %s gagal: %s", row["id"], exc)
            results.append({"monitor_id": int(row["id"]), "error": f"{type(exc).__name__}: {exc}", "alerts": []})
    return results


# ---------------------------------------------------------------------------
# Scheduler in-process
# ---------------------------------------------------------------------------
async def _scheduler_loop(interval: float) -> None:
    while True:
        try:
            _STATE["ticks"] = int(_STATE.get("ticks") or 0) + 1
            _STATE["last_tick"] = db.now_iso()
            results = await run_due_monitors()
            _STATE["last_results"] = [
                {k: r.get(k) for k in ("monitor_id", "scan_id", "status", "error", "findings_alerted", "diff_changes")}
                | {"alerts": len(r.get("alerts") or [])}
                for r in results
            ]
            _STATE["last_error"] = ""
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            _STATE["last_error"] = f"{type(exc).__name__}: {exc}"[:300]
            log.error("scheduler tick gagal: %s", exc)
        await asyncio.sleep(max(5.0, float(interval)))


def start_scheduler(interval: float = 60.0) -> asyncio.Task:
    """Mulai loop scheduler di event loop yang sedang berjalan (idempoten)."""
    task = _STATE.get("task")
    if task is not None and not task.done():
        return task
    _STATE.update({
        "interval": float(interval), "started_at": db.now_iso(), "last_tick": None,
        "ticks": 0, "last_error": "", "last_results": [],
    })
    task = asyncio.create_task(_scheduler_loop(float(interval)), name="goodseye-monitor-scheduler")
    _STATE["task"] = task
    log.info("scheduler monitor dimulai (interval cek %ss)", interval)
    return task


async def stop_scheduler() -> None:
    task = _STATE.get("task")
    _STATE["task"] = None
    if task is None or task.done():
        return
    task.cancel()
    try:
        await task
    except (asyncio.CancelledError, Exception):  # noqa: BLE001
        pass


def scheduler_status() -> dict[str, Any]:
    task = _STATE.get("task")
    running = bool(task is not None and not task.done())
    return {
        "running": running,
        "interval": _STATE.get("interval"),
        "started_at": _STATE.get("started_at"),
        "last_tick": _STATE.get("last_tick"),
        "ticks": _STATE.get("ticks", 0),
        "last_error": _STATE.get("last_error", ""),
        "last_results": _STATE.get("last_results") or [],
        "min_interval_seconds": MIN_INTERVAL_SECONDS,
    }
