"""Loader wordlist bawaan/user."""
from __future__ import annotations

from pathlib import Path

from .. import config


def resolve_wordlist(name: str) -> Path | None:
    candidates = [
        config.wordlists_dir() / name,
        config.PACKAGE_DIR / "data" / "wordlists" / name,
        config.data_dir() / "wordlists" / name,
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def load_lines(name: str, limit: int | None = None) -> list[str]:
    path = resolve_wordlist(name)
    if not path:
        return []
    out: list[str] = []
    seen: set[str] = set()
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line not in seen:
                seen.add(line)
                out.append(line)
                if limit and len(out) >= limit:
                    break
    except OSError:
        return []
    return out


def load_many(names: list[str], limit: int | None = None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for name in names:
        for item in load_lines(name):
            if item in seen:
                continue
            seen.add(item)
            out.append(item)
            if limit and len(out) >= limit:
                return out
    return out


def available_wordlists() -> list[str]:
    names: set[str] = set()
    for folder in (config.wordlists_dir(), config.PACKAGE_DIR / "data" / "wordlists"):
        try:
            if folder.is_dir():
                for p in folder.iterdir():
                    if p.is_file() and p.suffix == ".txt":
                        names.add(p.name)
        except OSError:
            continue
    return sorted(names)
