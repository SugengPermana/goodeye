"""Job manager in-process: antrian scan, streaming log via pelanggan antrian, cancel, riwayat."""
from __future__ import annotations

import asyncio
import traceback
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from .. import db
from . import diff
from .findings import Finding, coerce_finding, save_assets, save_findings
from .logger import audit, get_logger
from .redaction import redact_mapping, redact_text

log = get_logger("jobs")

JobRunner = Callable[["Job"], Awaitable[None]]


@dataclass
class Job:
    manager: "JobManager"
    id: int
    kind: str
    profile: str
    target: str
    engagement: str | None = None
    user_id: int | None = None
    options: dict[str, Any] = field(default_factory=dict)
    status: str = "queued"
    created_at: str = ""
    started_at: str | None = None
    finished_at: str | None = None
    logs: list[str] = field(default_factory=list)
    findings_count: int = 0
    assets_count: int = 0
    assets: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    task: asyncio.Task | None = None

    def log(self, message: str) -> None:
        self.manager._log(self, message)

    def add_finding(self, finding: Finding | dict) -> Finding:
        return self.manager._add_finding(self, finding)

    def add_asset(self, asset: Any) -> None:
        self.manager._add_asset(self, asset)


class JobManager:
    def __init__(self, max_concurrent: int = 3):
        self.max_concurrent = max(1, int(max_concurrent))
        self._jobs: dict[int, Job] = {}
        self._subs: dict[int, set[asyncio.Queue]] = {}
        self._global_subs: set[asyncio.Queue] = set()
        self._runner: JobRunner | None = None
        self._sem: asyncio.Semaphore | None = None

    # ------------------------------------------------------------------
    def set_runner(self, runner: JobRunner) -> None:
        self._runner = runner

    def _get_sem(self) -> asyncio.Semaphore:
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.max_concurrent)
        return self._sem

    # ------------------------------------------------------------------
    # Submit & eksekusi
    # ------------------------------------------------------------------
    async def submit(
        self,
        *,
        kind: str = "scan",
        target: str,
        profile: str,
        engagement: str | None = None,
        user_id: int | None = None,
        options: dict[str, Any] | None = None,
    ) -> Job:
        clean_options = redact_mapping(options or {})
        profile = (profile or "").strip().lower()
        target = (target or "").strip()
        now = db.now_iso()
        scan_id = db.execute(
            "INSERT INTO scans(user_id, profile, target, engagement, status, options_json, created_at) VALUES(?,?,?,?,?,?,?)",
            (user_id, profile, target, engagement or "", "queued", db.dumps(clean_options), now),
        )
        job = Job(
            manager=self,
            id=scan_id,
            kind=kind,
            profile=profile,
            target=target,
            engagement=engagement,
            user_id=user_id,
            options=clean_options,
            status="queued",
            created_at=now,
        )
        self._jobs[scan_id] = job
        self._broadcast(scan_id, {"type": "status", "scan_id": scan_id, "status": "queued", "profile": profile, "target": target})
        if self._runner is None:
            job.status = "failed"
            job.error = "runner belum dikonfigurasi"
            job.finished_at = db.now_iso()
            db.execute("UPDATE scans SET status='failed', error=?, finished_at=? WHERE id=?", (job.error, job.finished_at, scan_id))
            return job
        job.task = asyncio.create_task(self._run(job))
        return job

    async def _run(self, job: Job) -> None:
        assert self._runner is not None
        try:
            async with self._get_sem():
                if job.status == "cancelled":
                    return
                job.status = "running"
                job.started_at = db.now_iso()
                db.execute("UPDATE scans SET status='running', started_at=? WHERE id=?", (job.started_at, job.id))
                self._broadcast(job.id, {"type": "status", "scan_id": job.id, "status": "running"})
                try:
                    await self._runner(job)
                    if job.status == "running":
                        job.status = "done"
                except asyncio.CancelledError:
                    job.status = "cancelled"
                    self._log(job, "Scan dibatalkan oleh pengguna.")
                except Exception as exc:  # noqa: BLE001
                    job.status = "failed"
                    job.error = redact_text(f"{type(exc).__name__}: {exc}", 1500)
                    self._log(job, f"Scan gagal: {job.error}")
                    log.error("job %s gagal: %s\n%s", job.id, job.error, traceback.format_exc())
                finally:
                    job.finished_at = db.now_iso()
                    db.execute(
                        "UPDATE scans SET status=?, finished_at=?, error=? WHERE id=?",
                        (job.status, job.finished_at, job.error or None, job.id),
                    )
                    if job.assets and job.kind == "scan" and job.profile != "nik-scan":
                        try:
                            n = diff.save_snapshot(job.id, job.engagement or "", job.assets)
                            self._log(job, f"Snapshot aset disimpan ({n} aset) untuk diff/monitoring.")
                        except Exception as exc:  # noqa: BLE001
                            log.warning("gagal menyimpan snapshot scan %s: %s", job.id, exc)
                    self._broadcast(job.id, {
                        "type": "done",
                        "scan_id": job.id,
                        "status": job.status,
                        "findings_count": job.findings_count,
                        "assets_count": job.assets_count,
                        "error": job.error,
                    })
        except asyncio.CancelledError:
            # dibatalkan saat masih menunggu semaphore (queued)
            job.status = "cancelled"
            job.finished_at = db.now_iso()
            db.execute("UPDATE scans SET status='cancelled', finished_at=? WHERE id=?", (job.finished_at, job.id))
            self._broadcast(job.id, {"type": "done", "scan_id": job.id, "status": "cancelled"})

    async def cancel(self, job_id: int) -> bool:
        job = self._jobs.get(job_id)
        if not job or job.status in ("done", "failed", "cancelled"):
            return False
        job.status = "cancelled"
        if job.task and not job.task.done():
            # Task bisa belum sempat mulai (masih queued di event loop) sehingga
            # blok handler di _run tidak berjalan; pastikan baris DB ikut final.
            job.finished_at = db.now_iso()
            db.execute("UPDATE scans SET status='cancelled', finished_at=? WHERE id=? AND status IN ('queued','running')", (job.finished_at, job.id))
            job.task.cancel()
        else:
            job.finished_at = db.now_iso()
            db.execute("UPDATE scans SET status='cancelled', finished_at=? WHERE id=?", (job.finished_at, job.id))
            self._broadcast(job.id, {"type": "done", "scan_id": job.id, "status": "cancelled"})
        return True

    # ------------------------------------------------------------------
    # Event & data
    # ------------------------------------------------------------------
    def _log(self, job: Job, message: str) -> None:
        line = redact_text(str(message), 2000)
        if not line:
            return
        from datetime import datetime, timezone

        stamped = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {line}"
        job.logs.append(stamped)
        if len(job.logs) > 2000:
            del job.logs[: len(job.logs) - 2000]
        self._broadcast(job.id, {"type": "log", "scan_id": job.id, "line": stamped})

    def _add_finding(self, job: Job, finding: Finding | dict) -> Finding:
        f = coerce_finding(finding)
        save_findings(job.id, [f])
        job.findings_count += 1
        self._broadcast(job.id, {
            "type": "finding",
            "scan_id": job.id,
            "finding": {"name": f.name, "severity": f.severity, "module": f.module, "target": f.target, "confidence": f.confidence},
        })
        return f

    def _add_asset(self, job: Job, asset: Any) -> None:
        if isinstance(asset, str):
            asset = {"kind": "asset", "value": asset}
        if not isinstance(asset, dict) or not asset.get("value"):
            return
        save_assets(job.id, [asset])
        job.assets_count += 1
        job.assets.append({
            "kind": str(asset.get("kind") or "asset"),
            "value": str(asset.get("value") or "")[:2000],
            "meta": asset.get("meta") if isinstance(asset.get("meta"), dict) else {},
        })
        self._broadcast(job.id, {"type": "asset", "scan_id": job.id, "kind": asset.get("kind"), "value": str(asset.get("value"))[:300]})

    # ------------------------------------------------------------------
    # Pub/sub
    # ------------------------------------------------------------------
    def subscribe(self, scan_id: int | None = None) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        if scan_id is None:
            self._global_subs.add(q)
        else:
            self._subs.setdefault(scan_id, set()).add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue, scan_id: int | None = None) -> None:
        if scan_id is None:
            self._global_subs.discard(q)
        else:
            self._subs.get(scan_id, set()).discard(q)

    def _broadcast(self, scan_id: int, event: dict) -> None:
        targets = list(self._subs.get(scan_id, set())) + list(self._global_subs)
        for q in targets:
            try:
                q.put_nowait(event)
            except asyncio.QueueFull:
                # buang event terlama untuk subscriber lambat
                try:
                    q.get_nowait()
                    q.put_nowait(event)
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Query
    # ------------------------------------------------------------------
    def get(self, job_id: int) -> Job | None:
        return self._jobs.get(job_id)

    def snapshot(self, job: Job) -> dict:
        return {
            "id": job.id,
            "kind": job.kind,
            "profile": job.profile,
            "target": job.target,
            "engagement": job.engagement,
            "status": job.status,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "options": job.options,
            "findings_count": job.findings_count,
            "assets_count": job.assets_count,
            "error": job.error,
            "live": True,
        }

    def list_live(self) -> list[dict]:
        return [self.snapshot(j) for j in sorted(self._jobs.values(), key=lambda x: -x.id)]

    def scan_row(self, scan_id: int) -> dict | None:
        row = db.query_one("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if not row:
            return None
        job = self._jobs.get(scan_id)
        if job:
            snap = self.snapshot(job)
            snap["options"] = db.loads(row.get("options_json"), {}) or snap["options"]
            return snap
        row["options"] = db.loads(row.get("options_json"), {}) or {}
        row["live"] = False
        row["findings_count"] = int((db.query_one("SELECT COUNT(*) AS n FROM findings WHERE scan_id = ?", (scan_id,)) or {}).get("n", 0))
        row["assets_count"] = int((db.query_one("SELECT COUNT(*) AS n FROM assets WHERE scan_id = ?", (scan_id,)) or {}).get("n", 0))
        return row

    def list_history(self, limit: int = 100) -> list[dict]:
        rows = db.query("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),))
        out = []
        for row in rows:
            job = self._jobs.get(row["id"])
            if job:
                out.append(self.snapshot(job))
            else:
                row["options"] = db.loads(row.get("options_json"), {}) or {}
                row["live"] = False
                out.append(row)
        return out

    def mark_interrupted(self) -> int:
        cur = db.connect()
        try:
            n = cur.execute(
                "UPDATE scans SET status='failed', error=COALESCE(error, 'server restart'), finished_at=? WHERE status IN ('queued','running')",
                (db.now_iso(),),
            ).rowcount
            cur.commit()
            return int(n)
        finally:
            cur.close()


# Instance global yang dipakai web app & CLI
manager = JobManager()
