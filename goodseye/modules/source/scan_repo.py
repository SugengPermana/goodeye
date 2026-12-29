"""Source review (SAST-lite) + secret scan + SCA untuk sebuah repository.

- SAST: rule pack YAML di ``rules/*.yml`` (PHP, JS, TS, Go, Python) berbasis
  regex per-bahasa; setiap rule punya id, severity, CWE, CVSS, confidence,
  pattern, exclude_pattern opsional, dan remediasi.
- Secrets: ``source/secrets.py`` (working tree + riwayat git).
- SCA: ``source/sca_osv.py`` (manifest/lockfile → OSV.dev).

Input bisa direktori lokal atau URL GitHub (di-clone shallow ke direktori
sementara yang otomatis dihapus). Semua temuan memakai ``core.findings.Finding``
dengan secret yang sudah diredaksi.
"""
from __future__ import annotations

import asyncio
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable, Iterable
from urllib.parse import urlparse

import yaml

from ... import db
from ...core.findings import Finding
from ...core.redaction import redact_text
from . import sca_osv, secrets as secrets_mod

RULES_DIR = Path(__file__).resolve().parent / "rules"

EXCLUDE_DIRS = {
    "node_modules", ".venv", "venv", "env", ".git", "vendor", "dist", "build", "target",
    "__pycache__", ".tox", ".mypy_cache", ".next", ".nuxt", "bower_components", "site-packages",
    ".pytest_cache", "coverage", ".idea", ".vscode", ".terraform", "Pods", ".gradle", ".cache",
}

KNOWN_LANGUAGES = ("php", "javascript", "typescript", "golang", "python")
LANGUAGE_ALIASES = {
    "php": "php",
    "js": "javascript", "javascript": "javascript", "node": "javascript", "nodejs": "javascript",
    "ts": "typescript", "typescript": "typescript",
    "go": "golang", "golang": "golang",
    "py": "python", "python": "python",
}
MAX_MATCHES_PER_RULE_FILE = 25
_SNIPPET_LIMIT = 240


# ---------------------------------------------------------------------------
# Rule packs
# ---------------------------------------------------------------------------
def _compile_rule(raw: dict[str, Any], language: str) -> dict[str, Any] | None:
    rule_id = str(raw.get("id") or "").strip()
    pattern = str(raw.get("pattern") or "").strip()
    if not rule_id or not pattern:
        return None
    try:
        rx = re.compile(pattern, re.MULTILINE)
    except re.error:
        return None
    exclude = None
    if raw.get("exclude_pattern"):
        try:
            exclude = re.compile(str(raw["exclude_pattern"]), re.MULTILINE)
        except re.error:
            exclude = None
    return {
        "id": rule_id,
        "language": language,
        "title": str(raw.get("title") or rule_id).strip(),
        "severity": str(raw.get("severity") or "medium").strip().lower(),
        "confidence": str(raw.get("confidence") or "medium").strip().lower(),
        "cwe": str(raw.get("cwe") or "").strip(),
        "cvss": float(raw["cvss"]) if isinstance(raw.get("cvss"), (int, float)) else None,
        "remediation": str(raw.get("remediation") or "").strip(),
        "pattern": pattern,
        "exclude_pattern": str(raw.get("exclude_pattern") or "").strip() or None,
        "_rx": rx,
        "_exclude": exclude,
    }


def load_rule_packs(rules_dir: str | Path | None = None) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Muat semua rule pack YAML. Return ``(packs, errors)``.

    ``packs``: ``{language: {language, name, extensions:[...], rules:[...]}}``.
    """
    base = Path(rules_dir) if rules_dir else RULES_DIR
    packs: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    if not base.is_dir():
        return packs, [f"direktori rules tidak ditemukan: {base}"]
    for path in sorted(base.glob("*.yml")) + sorted(base.glob("*.yaml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        if not isinstance(data, dict):
            errors.append(f"{path.name}: format tidak valid")
            continue
        language = str(data.get("language") or path.stem).strip().lower()
        extensions = tuple(
            (str(e).strip().lower() if str(e).strip().startswith(".") else "." + str(e).strip().lower())
            for e in (data.get("extensions") or []) if str(e).strip()
        )
        rules: list[dict[str, Any]] = []
        for raw in data.get("rules") or []:
            if not isinstance(raw, dict):
                continue
            compiled = _compile_rule(raw, language)
            if compiled:
                rules.append(compiled)
            else:
                errors.append(f"{path.name}: rule tidak valid ({raw.get('id') or '?'})")
        packs[language] = {
            "language": language,
            "name": str(data.get("name") or language),
            "extensions": extensions,
            "rules": rules,
            "file": path.name,
        }
    return packs, errors


def _normalize_languages(languages: Iterable[str] | str | None, packs: dict[str, dict[str, Any]]) -> set[str] | None:
    """Return set bahasa terpilih, atau None = semua."""
    if languages is None:
        return None
    if isinstance(languages, str):
        items = [languages]
    else:
        items = list(languages)
    cleaned = [str(x).strip().lower() for x in items if str(x).strip()]
    if not cleaned or any(x == "auto" or x == "all" for x in cleaned):
        return None
    selected: set[str] = set()
    for item in cleaned:
        lang = LANGUAGE_ALIASES.get(item)
        if lang and lang in packs:
            selected.add(lang)
    return selected or None


def _extension_map(packs: dict[str, dict[str, Any]], selected: set[str] | None = None) -> dict[str, str]:
    ext_map: dict[str, str] = {}
    for lang, pack in packs.items():
        if selected is not None and lang not in selected:
            continue
        for ext in pack["extensions"]:
            ext_map.setdefault(ext.lower(), lang)
    return ext_map


def detect_language(path: str | Path, packs: dict[str, dict[str, Any]], selected: set[str] | None = None) -> str | None:
    """Tentukan bahasa berdasarkan ekstensi file."""
    suffix = Path(path).suffix.lower()
    if not suffix:
        return None
    return _extension_map(packs, selected).get(suffix)


def _extract_snippet(text: str, start: int, end: int, match_text: str) -> tuple[int, int, str]:
    """Return (line_no, column, snippet) untuk match pada offset ``start``."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end == -1:
        line_end = len(text)
    line_no = text.count("\n", 0, start) + 1
    column = start - line_start + 1
    raw_line = text[line_start:line_end].strip()
    if not raw_line:
        raw_line = " ".join(match_text.split())
    snippet = re.sub(r"\s+", " ", raw_line).strip()
    if len(snippet) > _SNIPPET_LIMIT:
        snippet = snippet[: _SNIPPET_LIMIT - 1] + "…"
    # redaksi nilai sensitif sebelum keluar dari fungsi
    snippet = redact_text(snippet).replace("\n", " ")
    if len(snippet) > _SNIPPET_LIMIT + 40:
        snippet = snippet[: _SNIPPET_LIMIT + 39] + "…"
    return line_no, column, snippet


def scan_text_content(
    text: str,
    rel_path: str,
    packs: dict[str, dict[str, Any]],
    *,
    language: str | None = None,
) -> list[dict[str, Any]]:
    """Jalankan seluruh rule bahasa tertentu terhadap konten file."""
    lang = language or detect_language(rel_path, packs)
    if not lang or lang not in packs:
        return []
    matches: list[dict[str, Any]] = []
    for rule in packs[lang]["rules"]:
        rx: re.Pattern[str] = rule["_rx"]
        exclude: re.Pattern[str] | None = rule["_exclude"]
        count = 0
        for m in rx.finditer(text):
            if count >= MAX_MATCHES_PER_RULE_FILE:
                break
            start, end = m.start(), m.end()
            if start == end:
                # pattern nol-lebar: lewati agar tidak loop/derau
                continue
            line_no, column, snippet = _extract_snippet(text, start, end, m.group(0))
            if exclude is not None:
                line_start = text.rfind("\n", 0, start) + 1
                line_end = text.find("\n", start)
                if line_end == -1:
                    line_end = len(text)
                full_line = text[line_start:line_end]
                if exclude.search(full_line) or exclude.search(text[line_start:min(len(text), line_end + 1)]):
                    continue
            matches.append({
                "rule_id": rule["id"],
                "language": lang,
                "title": rule["title"],
                "severity": rule["severity"],
                "confidence": rule["confidence"],
                "cwe": rule["cwe"],
                "cvss": rule["cvss"],
                "file": rel_path,
                "line": line_no,
                "column": column,
                "snippet": snippet,
                "remediation": rule["remediation"],
            })
            count += 1
    return matches


def scan_file(path: str | Path, packs: dict[str, dict[str, Any]], rel: str | None = None,
              max_bytes: int = 1_000_000, selected: set[str] | None = None) -> list[dict[str, Any]]:
    """Scan satu file; bahasa dideteksi dari ekstensi."""
    p = Path(path)
    lang = detect_language(p, packs, selected)
    if not lang:
        return []
    try:
        if p.stat().st_size > max_bytes:
            return []
        text = p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text_content(text, rel or p.name, packs, language=lang)


# ---------------------------------------------------------------------------
# Findings SAST
# ---------------------------------------------------------------------------
def sast_findings(matches: Iterable[dict[str, Any]], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for m in matches:
        lang = str(m.get("language") or "unknown")
        loc = f"{m.get('file', '?')}:{m.get('line', 0)}"
        evidence = (
            f"Lokasi: {loc}" + (f":{m.get('column')}" if m.get("column") else "") + "\n"
            f"Rule: {m.get('rule_id')} ({lang})\n"
            f"Severity: {m.get('severity')} · Confidence: {m.get('confidence')}\n"
            f"Kode: {m.get('snippet', '')}"
        )
        findings.append(Finding(
            target=target,
            module=f"source/sast/{lang}",
            name=f"{m.get('title') or m.get('rule_id')} [{m.get('file')}:{m.get('line')}]",
            severity=str(m.get("severity") or "medium"),
            confidence=str(m.get("confidence") or "medium"),
            evidence=evidence,
            remediation=str(m.get("remediation") or "Terapkan praktik coding yang aman dan validasi input."),
            cwe=str(m.get("cwe") or ""),
            cvss=m.get("cvss"),
            meta={
                "rule_id": m.get("rule_id"), "file": m.get("file"), "line": m.get("line"),
                "column": m.get("column"), "language": lang, "snippet": m.get("snippet"),
            },
        ))
    return findings


# ---------------------------------------------------------------------------
# Clone repo remote (GitHub URL)
# ---------------------------------------------------------------------------
_REMOTE_PREFIXES = ("http://", "https://", "git@", "ssh://", "git://")


def _is_remote_repo(value: str) -> bool:
    s = str(value or "").strip()
    return s.startswith(_REMOTE_PREFIXES) or s.startswith("github.com/")


def _clone_repo(url: str, depth: int = 50, timeout: int = 180) -> tuple[Path | None, str, str]:
    """Clone shallow ke direktori temp. Return (path|None, error, resolved_url)."""
    resolved = "https://" + url if url.startswith("github.com/") else url
    tmp = Path(tempfile.mkdtemp(prefix="goodseye-repo-"))
    target = tmp / "repo"
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", str(max(1, int(depth))), "--no-tags", "--quiet", resolved, str(target)],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, env=env,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        return None, f"git clone gagal: {str(exc)[:200]}", resolved
    if proc.returncode != 0 or not target.exists():
        shutil.rmtree(tmp, ignore_errors=True)
        err = (proc.stderr or proc.stdout or "git clone gagal").strip().splitlines()
        return None, f"git clone gagal: {(err[-1] if err else 'unknown')[:250]}", resolved
    return target, "", resolved


# ---------------------------------------------------------------------------
# Orkestrasi
# ---------------------------------------------------------------------------
async def scan_repo(
    root: str | Path,
    *,
    languages: Iterable[str] | str | None = None,
    include_secrets: bool = True,
    include_history: bool = True,
    include_sca: bool = True,
    exclude_dirs: set[str] | None = None,
    max_files: int = 2000,
    max_file_bytes: int = 1_000_000,
    transport: Any = None,
    osv_query: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Scan source repository (lokal atau URL git) untuk SAST + secret + SCA."""
    raw_target = str(root).strip()
    errors: list[str] = []
    cleanup: Path | None = None
    target_label = raw_target

    if _is_remote_repo(raw_target):
        if log:
            log(f"  clone {raw_target} (shallow)…")
        cloned, err, resolved = _clone_repo(raw_target)
        if cloned is None:
            return {
                "target": raw_target, "files_scanned": 0, "languages": {}, "matches": [],
                "secret_matches": [], "sca": None, "findings": [], "errors": [err],
                "truncated": False,
            }
        root_path = cloned
        cleanup = cloned.parent
        target_label = resolved
    else:
        root_path = Path(raw_target)

    try:
        if not root_path.exists():
            errors.append(f"path tidak ditemukan: {root_path}")
            return {
                "target": target_label, "files_scanned": 0, "languages": {}, "matches": [],
                "secret_matches": [], "sca": None, "findings": [], "errors": errors,
                "truncated": False,
            }

        packs, pack_errors = load_rule_packs()
        errors.extend(pack_errors)
        selected = _normalize_languages(languages, packs)
        ext_map = _extension_map(packs, selected)
        exclude = set(EXCLUDE_DIRS)
        if exclude_dirs:
            exclude |= {str(d).strip() for d in exclude_dirs if str(d).strip()}

        # --- kumpulkan file kandidat
        candidates: list[tuple[Path, str, str]] = []
        truncated = False
        if root_path.is_file():
            lang = ext_map.get(root_path.suffix.lower())
            if lang:
                candidates.append((root_path, root_path.name, lang))
        else:
            for dirpath, dirnames, filenames in os.walk(root_path):
                dirnames[:] = sorted(d for d in dirnames if d not in exclude)
                for fn in sorted(filenames):
                    ext = os.path.splitext(fn)[1].lower()
                    lang = ext_map.get(ext)
                    if not lang:
                        continue
                    full = Path(dirpath) / fn
                    rel = str(full.relative_to(root_path)).replace("\\", "/")
                    candidates.append((full, rel, lang))
                    if len(candidates) >= max_files:
                        truncated = True
                        break
                if truncated:
                    break

        matches: list[dict[str, Any]] = []
        language_counts: dict[str, int] = {}
        files_scanned = 0
        for full, rel, lang in candidates:
            try:
                if full.stat().st_size > max_file_bytes:
                    continue
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            language_counts[lang] = language_counts.get(lang, 0) + 1
            matches.extend(scan_text_content(text, rel, packs, language=lang))
        if truncated:
            errors.append(f"batas max_files ({max_files}) tercapai; sebagian file tidak dipindai")
        if log:
            langs_txt = ", ".join(f"{k}={v}" for k, v in sorted(language_counts.items())) or "-"
            log(f"  SAST: {files_scanned} file dipindai ({langs_txt}), {len(matches)} match")

        # --- secrets
        secret_report: dict[str, Any] = {"matches": [], "files_scanned": 0, "commits_scanned": 0, "errors": []}
        if include_secrets:
            secret_report = await asyncio.to_thread(
                secrets_mod.scan_repository_secrets,
                root_path,
                include_history=include_history and root_path.is_dir(),
                log=log,
            )
            errors.extend(secret_report.get("errors") or [])

        # --- SCA
        sca_report: dict[str, Any] | None = None
        if include_sca and root_path.is_dir():
            try:
                sca_report = await sca_osv.scan_manifests(
                    root_path, transport=transport, query=osv_query, log=log,
                )
                errors.extend(sca_report.get("errors") or [])
            except Exception as exc:  # noqa: BLE001
                errors.append(f"SCA gagal: {str(exc)[:200]}")
                sca_report = {"manifests": [], "packages": [], "package_count": 0, "results": [], "ok": False,
                              "error": errors[-1], "errors": errors[-1:]}
        elif include_sca and root_path.is_file():
            # scan satu manifest file
            items = sca_osv.parse_manifest_file(root_path)
            if items:
                pkgs = [{**p, "manifest": root_path.name} for p in items]
                sca_report = {"root": str(root_path), "manifests": [{"file": root_path.name, "kind": root_path.name, "packages": len(pkgs)}],
                              "packages": pkgs, "package_count": len(pkgs), "errors": [], "query": None,
                              "results": [], "ok": True, "error": ""}
                if osv_query and pkgs:
                    q = await sca_osv.query_osv(pkgs, transport=transport)
                    sca_report["results"] = q.get("results") or []
                    sca_report["query"] = {k: v for k, v in q.items() if k != "results"}
                    sca_report["ok"] = bool(q.get("ok"))
                    sca_report["error"] = q.get("error") or ""

        findings: list[Finding] = []
        findings.extend(sast_findings(matches, target_label))
        findings.extend(secrets_mod.secret_findings(secret_report.get("matches") or [], target_label))
        if sca_report:
            findings.extend(sca_osv.sca_findings(sca_report, target_label))

        if log:
            log(f"  source scan selesai: {len(findings)} temuan total "
                f"(SAST {len(matches)}, secret {len(secret_report.get('matches') or [])}, "
                f"SCA {len(sca_report.get('results') or []) if sca_report else 0})")

        return {
            "target": target_label,
            "files_scanned": files_scanned,
            "languages": language_counts,
            "matches": matches,
            "secret_matches": secret_report.get("matches") or [],
            "secret_meta": {
                "files_scanned": secret_report.get("files_scanned", 0),
                "commits_scanned": secret_report.get("commits_scanned", 0),
            },
            "sca": sca_report,
            "findings": findings,
            "errors": errors,
            "truncated": truncated,
        }
    finally:
        if cleanup is not None:
            shutil.rmtree(cleanup, ignore_errors=True)


def report_to_dict(report: dict[str, Any]) -> dict[str, Any]:
    """Versi JSON-serializable dari hasil ``scan_repo`` (Finding → dict)."""
    out: dict[str, Any] = {}
    for key, value in (report or {}).items():
        if key == "findings":
            out[key] = [f.to_dict() if hasattr(f, "to_dict") else f for f in value or []]
        else:
            out[key] = value
    return out


def persist_code_scan(scan_id: int | None, target: str, language: str,
                      findings_count: int, result_json: Any = None) -> int:
    """Simpan hasil source scan ke tabel ``code_scans``. Return id baris."""
    if result_json is not None and not isinstance(result_json, str):
        result_json = db.dumps(result_json)
    return db.execute(
        "INSERT INTO code_scans(scan_id, target, language, findings_count, result_json, created_at) VALUES(?,?,?,?,?,?)",
        (scan_id, target, language, int(findings_count), result_json, db.now_iso()),
    )


def extract_owner_repo(url: str) -> tuple[str, str] | None:
    """Helper: ambil (owner, repo) dari URL GitHub."""
    try:
        parsed = urlparse(url if "://" in url else "https://" + url)
        parts = [p for p in parsed.path.strip("/").split("/") if p]
        if parsed.netloc.lower().endswith("github.com") and len(parts) >= 2:
            return parts[0], parts[1].removesuffix(".git")
    except Exception:  # noqa: BLE001
        pass
    return None
