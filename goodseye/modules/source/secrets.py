"""Secret scanning untuk source repository: working tree + riwayat git.

Modul ini membungkus detektor di ``modules/osint/github_secrets.py`` agar
dipakai ulang oleh ``source scan``/``code scan``. Nilai secret TIDAK pernah
dikembalikan mentah — selalu masked — dan ``_raw`` dibuang dari hasil publik.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

from ...core.findings import Finding
from ..osint import github_secrets


def _dedupe_matches(matches: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[tuple[str, str, str]] = set()
    out: list[dict[str, Any]] = []
    for m in matches:
        if not isinstance(m, dict):
            continue
        key = (str(m.get("secret_type") or ""), str(m.get("location") or ""), str(m.get("masked") or ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(m)
    return out


def scan_repository_secrets(
    root: str | Path,
    *,
    include_history: bool = True,
    max_commits: int = 200,
    max_files: int = 5000,
    max_file_bytes: int = 1_000_000,
    exclude_dirs: set[str] | None = None,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Scan file di working tree + (opsional) riwayat git.

    Return ``{matches, files_scanned, commits_scanned, errors}``; setiap match
    sudah tanpa nilai secret mentah (``_raw`` dibuang).
    """
    root_path = Path(root)
    errors: list[str] = []
    matches: list[dict[str, Any]] = []
    files_scanned = 0
    commits_scanned = 0

    if not root_path.exists():
        return {
            "matches": [], "files_scanned": 0, "commits_scanned": 0,
            "errors": [f"path tidak ditemukan: {root_path}"],
        }

    try:
        fs = github_secrets.scan_files(
            root_path, max_file_bytes=max_file_bytes, max_files=max_files,
            exclude_dirs=exclude_dirs, log=log,
        )
        files_scanned = int(fs.get("files_scanned") or 0)
        matches.extend(fs.get("matches") or [])
        if fs.get("error"):
            errors.append(str(fs["error"]))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"scan file gagal: {str(exc)[:200]}")

    git_dir = root_path if (root_path / ".git").exists() else None
    if git_dir is not None and include_history and max_commits > 0:
        try:
            hist = github_secrets.scan_git_history(git_dir, max_commits=max_commits)
            commits_scanned = int(hist.get("commits_scanned") or 0)
            matches.extend(hist.get("matches") or [])
            if hist.get("error"):
                errors.append(str(hist["error"]))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"scan riwayat git gagal: {str(exc)[:200]}")

    unique = _dedupe_matches(matches)
    public = github_secrets.public_matches(unique)
    if log:
        log(f"  secrets: {len(public)} temuan dari {files_scanned} file"
            + (f" + {commits_scanned} commit" if commits_scanned else ""))
    return {
        "matches": public,
        "files_scanned": files_scanned,
        "commits_scanned": commits_scanned,
        "errors": errors,
    }


def secret_findings(matches: Iterable[dict[str, Any]], target: str) -> list[Finding]:
    """Konversi match secret menjadi Finding (module ``source/secrets``)."""
    return github_secrets.matches_to_findings(list(matches), target, module="source/secrets")
