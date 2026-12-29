"""Loader template YAML: bawaan + user, hot-reload, enable/disable, import."""
from __future__ import annotations

import io
import json
import time
import zipfile
from pathlib import Path
from typing import Any

import httpx
import yaml

from .. import config, db
from ..core.redaction import redact_text
from ..core.templates import TemplateError, normalize_template, validate_template
from .schema import from_nuclei, parse_template_text

BUILTIN_DIR = Path(__file__).resolve().parent / "templates"
MAX_TEMPLATE_BYTES = 512 * 1024
MAX_ZIP_BYTES = 5 * 1024 * 1024
MAX_ZIP_FILES = 100


def _safe_name(filename: str) -> str:
    base = Path(str(filename).replace("\\", "/")).name
    base = "".join(c for c in base if c.isalnum() or c in "._-").strip("._")
    if not base:
        base = "template.yaml"
    if not base.lower().endswith((".yaml", ".yml")):
        base += ".yaml"
    return base[:80]


class TemplateStore:
    def __init__(self, user_dir: Path | None = None, builtin_dir: Path | None = None):
        self.builtin_dir = Path(builtin_dir) if builtin_dir else BUILTIN_DIR
        self.user_dir = Path(user_dir) if user_dir else config.user_templates_dir()
        self._cache: dict[str, dict] = {}
        self._mtimes: dict[str, float] = {}
        self._errors: dict[str, list[str]] = {}

    # ------------------------------------------------------------------
    def _files(self) -> list[tuple[Path, str]]:
        files: list[tuple[Path, str]] = []
        for folder, source in ((self.builtin_dir, "builtin"), (self.user_dir, "user")):
            try:
                if not folder.is_dir():
                    continue
                for p in sorted(folder.iterdir()):
                    if p.is_file() and p.suffix.lower() in (".yaml", ".yml"):
                        files.append((p, source))
            except OSError:
                continue
        return files

    def _read_file(self, path: Path, source: str) -> dict:
        raw = path.read_bytes()
        if len(raw) > MAX_TEMPLATE_BYTES:
            raise TemplateError("ukuran template melebihi 512 KB")
        text = raw.decode("utf-8", errors="replace")
        tpl = parse_template_text(text)
        tpl["_path"] = str(path)
        tpl["_source"] = source
        tpl["_mtime"] = path.stat().st_mtime
        return tpl

    def load_all(self, sync_db: bool = True, force: bool = False) -> list[dict]:
        seen_ids: set[str] = set()
        loaded: list[dict] = []
        for path, source in self._files():
            key = str(path)
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            cached = self._cache.get(key)
            if not force and cached is not None and self._mtimes.get(key) == mtime:
                tpl = cached
            else:
                try:
                    tpl = self._read_file(path, source)
                    self._cache[key] = tpl
                    self._mtimes[key] = mtime
                    self._errors.pop(key, None)
                except TemplateError as exc:
                    self._errors[key] = exc.errors
                    self._cache.pop(key, None)
                    self._mtimes[key] = mtime
                    continue
                except Exception as exc:  # file rusak
                    self._errors[key] = [str(exc)]
                    continue
            seen_ids.add(key)
            loaded.append(tpl)
        # buang cache file yang sudah hilang
        for key in list(self._cache):
            if key not in seen_ids:
                self._cache.pop(key, None)
                self._mtimes.pop(key, None)
        # template user menimpa template bawaan dengan id sama
        by_id: dict[str, dict] = {}
        for tpl in loaded:
            existing = by_id.get(tpl["id"])
            if existing is None or (existing.get("_source") == "builtin" and tpl.get("_source") == "user"):
                by_id[tpl["id"]] = tpl
        result = list(by_id.values())
        if sync_db:
            self._sync_db(result)
        return result

    def _sync_db(self, templates: list[dict]) -> None:
        try:
            existing = {r["template_id"]: r for r in db.query("SELECT * FROM templates")}
        except Exception:
            return
        now = db.now_iso()
        active_ids = set()
        for tpl in templates:
            tid = tpl["id"]
            active_ids.add(tid)
            info = tpl["info"]
            tags = ",".join(info.get("tags") or [])
            old = existing.get(tid)
            enabled = int(old["enabled"]) if old else 1
            if old:
                db.execute(
                    "UPDATE templates SET name=?, severity=?, tags=?, source=?, path=?, updated_at=? WHERE template_id=?",
                    (info.get("name", tid), info.get("severity", "info"), tags, tpl.get("_source", "builtin"), tpl.get("_path", ""), now, tid),
                )
            else:
                db.execute(
                    "INSERT INTO templates(template_id, name, severity, tags, enabled, source, path, updated_at) VALUES(?,?,?,?,?,?,?,?)",
                    (tid, info.get("name", tid), info.get("severity", "info"), tags, enabled, tpl.get("_source", "builtin"), tpl.get("_path", ""), now),
                )
        for tid in existing:
            if tid not in active_ids:
                db.execute("DELETE FROM templates WHERE template_id = ?", (tid,))

    # ------------------------------------------------------------------
    def template_enabled(self, template_id: str, default: bool = True) -> bool:
        row = db.query_one("SELECT enabled FROM templates WHERE template_id = ?", (template_id,))
        if not row:
            return default
        return bool(row["enabled"])

    def list_templates(self, tags: list[str] | None = None, severity: str | None = None,
                       enabled_only: bool = False, include_source: bool = False) -> list[dict]:
        templates = self.load_all()
        want_tags = {t.strip().lower() for t in (tags or []) if t.strip()}
        out: list[dict] = []
        for tpl in templates:
            info = tpl["info"]
            if want_tags and not want_tags.intersection({str(t).lower() for t in info.get("tags") or []}):
                continue
            if severity and info.get("severity") != severity:
                continue
            enabled = self.template_enabled(tpl["id"])
            if enabled_only and not enabled:
                continue
            item = {
                "id": tpl["id"],
                "name": info.get("name", tpl["id"]),
                "severity": info.get("severity", "info"),
                "tags": info.get("tags") or [],
                "author": info.get("author") or [],
                "description": info.get("description") or "",
                "intrusive": bool(info.get("intrusive")),
                "cwe": info.get("cwe") or "",
                "cvss": info.get("cvss"),
                "enabled": enabled,
            }
            if include_source:
                item["source"] = tpl.get("_source", "builtin")
                item["path"] = tpl.get("_path", "")
                item["requests"] = len(tpl.get("requests") or [])
                item["raw"] = tpl
            out.append(item)
        return out

    def get(self, template_id: str) -> dict | None:
        for tpl in self.load_all():
            if tpl["id"] == template_id:
                return tpl
        return None

    def set_enabled(self, template_id: str, enabled: bool) -> bool:
        row = db.query_one("SELECT id FROM templates WHERE template_id = ?", (template_id,))
        if not row:
            self.load_all()
            row = db.query_one("SELECT id FROM templates WHERE template_id = ?", (template_id,))
            if not row:
                return False
        db.execute("UPDATE templates SET enabled = ?, updated_at = ? WHERE template_id = ?", (1 if enabled else 0, db.now_iso(), template_id))
        return True

    def errors(self) -> dict[str, list[str]]:
        return dict(self._errors)

    # ------------------------------------------------------------------
    def validate_text(self, text: str) -> tuple[bool, list[str], dict | None]:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            return False, [f"YAML tidak valid: {exc}"], None
        if not isinstance(data, dict):
            return False, ["template harus berupa mapping YAML"], None
        info = data.get("info") or {}
        nuclei_style = "http" in data or (isinstance(info, dict) and isinstance(info.get("author"), str))
        candidate = from_nuclei(data) if nuclei_style else data
        errors = validate_template(candidate)
        if errors:
            return False, errors, None
        try:
            return True, [], normalize_template(candidate)
        except TemplateError as exc:
            return False, exc.errors, None

    def validate_file(self, path: str | Path) -> tuple[bool, list[str], dict | None]:
        p = Path(path)
        if not p.is_file():
            return False, [f"file tidak ditemukan: {path}"], None
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return False, [str(exc)], None
        return self.validate_text(text)

    def import_text(self, text: str, filename: str = "template.yaml") -> dict:
        ok, errors, tpl = self.validate_text(text)
        if not ok or tpl is None:
            raise TemplateError(errors)
        self.user_dir.mkdir(parents=True, exist_ok=True)
        safe = _safe_name(filename)
        target = self.user_dir / safe
        # jangan menimpa file dengan id berbeda tanpa peringatan: pakai nama file unik
        if target.exists():
            try:
                existing = parse_template_text(target.read_text(encoding="utf-8", errors="replace"))
                if existing.get("id") != tpl["id"]:
                    target = self.user_dir / f"{tpl['id']}.yaml"
            except Exception:
                target = self.user_dir / f"{tpl['id']}.yaml"
        target.write_text(text, encoding="utf-8")
        # hapus file lama dengan id sama (kecuali target)
        for other in self.user_dir.glob("*.y*ml"):
            if other.resolve() == target.resolve():
                continue
            try:
                ot = parse_template_text(other.read_text(encoding="utf-8", errors="replace"))
                if ot.get("id") == tpl["id"]:
                    other.unlink(missing_ok=True)
            except Exception:
                continue
        self.load_all(force=True)
        return {"id": tpl["id"], "name": tpl["info"]["name"], "path": str(target), "severity": tpl["info"]["severity"], "tags": tpl["info"]["tags"]}

    def import_file(self, path: str | Path) -> dict:
        p = Path(path)
        if p.suffix.lower() == ".zip":
            return {"results": self.import_zip_bytes(p.read_bytes())}
        return self.import_text(p.read_text(encoding="utf-8", errors="replace"), p.name)

    def import_url(self, url: str, timeout: float = 20.0) -> dict:
        try:
            resp = httpx.get(url, timeout=timeout, follow_redirects=True, headers={"User-Agent": "GoodsEye/2.0 template-import"})
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise TemplateError(f"gagal mengunduh template: {exc}") from exc
        if len(resp.content) > MAX_TEMPLATE_BYTES:
            raise TemplateError("template terlalu besar (>512 KB)")
        filename = _safe_name(url.split("?")[0].rsplit("/", 1)[-1] or "template.yaml")
        if filename.lower().endswith(".zip"):
            return {"results": self.import_zip_bytes(resp.content)}
        return self.import_text(resp.text, filename)

    def import_zip_bytes(self, data: bytes) -> list[dict]:
        if len(data) > MAX_ZIP_BYTES:
            raise TemplateError("zip terlalu besar (>5 MB)")
        results: list[dict] = []
        try:
            zf = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise TemplateError("file zip tidak valid") from exc
        with zf:
            entries = [n for n in zf.namelist() if not n.endswith("/") and n.lower().endswith((".yaml", ".yml"))]
            if len(entries) > MAX_ZIP_FILES:
                raise TemplateError(f"terlalu banyak file template dalam zip (maks {MAX_ZIP_FILES})")
            for name in entries:
                # tolak path traversal
                if ".." in Path(name).parts or name.startswith(("/", "\\")) or ":" in name:
                    results.append({"file": name, "ok": False, "errors": ["path tidak aman diabaikan"]})
                    continue
                info = zf.getinfo(name)
                if info.file_size > MAX_TEMPLATE_BYTES:
                    results.append({"file": name, "ok": False, "errors": ["file terlalu besar"]})
                    continue
                raw = zf.read(name)
                try:
                    text = raw.decode("utf-8", errors="replace")
                    imported = self.import_text(text, Path(name).name)
                    results.append({"file": name, "ok": True, **imported})
                except TemplateError as exc:
                    results.append({"file": name, "ok": False, "errors": exc.errors})
                except Exception as exc:
                    results.append({"file": name, "ok": False, "errors": [redact_text(str(exc))]})
        return results


_STORE: TemplateStore | None = None


def get_store() -> TemplateStore:
    global _STORE
    if _STORE is None:
        _STORE = TemplateStore()
    return _STORE


def reset_store() -> None:
    global _STORE
    _STORE = None
