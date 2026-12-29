"""Fingerprint teknologi (bahasa/framework) dari header, cookie, dan body."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping


def _rule(name: str, category: str, tags: list[str], wordlists: list[str], signals: list[tuple[str, str, str]]) -> dict:
    """signals: (source: header|cookie|body|server, key, regex)"""
    return {"name": name, "category": category, "tags": tags, "wordlists": wordlists, "signals": signals}


TECH_RULES: list[dict] = [
    _rule("PHP", "language", ["php"], ["paths-php.txt"], [
        ("header", "x-powered-by", r"(?i)\bphp/?([\d.]+)?"),
        ("cookie", "phpsessid", r".+"),
        ("body", "", r"(?i)\.php(?:[\"'?#/]|$)"),
    ]),
    _rule("Laravel", "framework", ["php", "laravel"], ["paths-php.txt", "paths-laravel.txt"], [
        ("cookie", "laravel_session", r".+"),
        ("cookie", "xsrf-token", r".+"),
        ("body", "", r"(?i)laravel|ignition|livewire"),
    ]),
    _rule("WordPress", "cms", ["php", "wordpress"], ["paths-php.txt", "paths-wordpress.txt"], [
        ("body", "", r"(?i)/wp-(?:content|includes)/"),
        ("body", "", r"(?i)<meta[^>]+generator[^>]+wordpress"),
        ("header", "link", r"(?i)wp-json"),
        ("header", "x-pingback", r".+"),
    ]),
    _rule("CodeIgniter", "framework", ["php", "codeigniter"], ["paths-php.txt"], [
        ("cookie", "ci_session", r".+"),
        ("body", "", r"(?i)codeigniter"),
    ]),
    _rule("Symfony", "framework", ["php", "symfony"], ["paths-php.txt"], [
        ("cookie", "symfony", r".+"),
        ("header", "x-debug-token", r".+"),
        ("body", "", r"(?i)symfony|_wdt/|profiler"),
    ]),
    _rule("Express", "framework", ["node", "express"], ["paths-js.txt"], [
        ("header", "x-powered-by", r"(?i)^express\b"),
    ]),
    _rule("Next.js", "framework", ["node", "nextjs", "react"], ["paths-js.txt", "paths-nextjs.txt"], [
        ("header", "x-powered-by", r"(?i)^next\.js"),
        ("header", "x-nextjs-cache", r".+"),
        ("body", "", r"__NEXT_DATA__|/_next/static/"),
    ]),
    _rule("NestJS", "framework", ["node", "nestjs"], ["paths-js.txt"], [
        ("header", "x-powered-by", r"(?i)nest"),
        ("body", "", r"(?i)nestjs"),
    ]),
    _rule("React", "library", ["node", "react"], ["paths-js.txt"], [
        ("body", "", r"data-reactroot|react(?:-dom)?(?:\.production)?(?:\.min)?\.js|__REACT_DEVTOOLS_GLOBAL_HOOK__"),
    ]),
    _rule("Vue.js", "library", ["node", "vue"], ["paths-js.txt"], [
        ("body", "", r"data-v-[0-9a-f]{6,8}|__VUE__|vue(?:\.runtime)?(?:\.global)?(?:\.prod)?\.js"),
    ]),
    _rule("Angular", "framework", ["node", "angular"], ["paths-js.txt"], [
        ("body", "", r"ng-version=|_nghost-|ng-app=|angular(?:\.min)?\.js"),
    ]),
    _rule("Go", "language", ["go"], ["paths-go.txt"], [
        ("header", "x-powered-by", r"(?i)^(go|gin|echo|fiber)"),
        ("header", "server", r"(?i)^(go|gin|echo|fiber)\b"),
        ("body", "", r"(?m)^404 page not found\s*$"),
    ]),
    _rule("Gin", "framework", ["go", "gin"], ["paths-go.txt"], [
        ("header", "server", r"(?i)gin"),
        ("body", "", r"(?i)\bgin-gonic\b|\[GIN\]"),
    ]),
    _rule("Echo", "framework", ["go", "echo"], ["paths-go.txt"], [
        ("header", "server", r"(?i)echo"),
        ("body", "", r"\{\"message\":\"Not Found\"\}"),
    ]),
    _rule("Fiber", "framework", ["go", "fiber"], ["paths-go.txt"], [
        ("header", "x-powered-by", r"(?i)fiber"),
    ]),
    _rule("Django", "framework", ["python", "django"], ["paths-python.txt", "paths-django.txt"], [
        ("cookie", "csrftoken", r".+"),
        ("body", "", r"csrfmiddlewaretoken"),
        ("header", "x-frame-options", r"(?i)^deny$"),
    ]),
    _rule("Flask", "framework", ["python", "flask"], ["paths-python.txt"], [
        ("header", "server", r"(?i)werkzeug"),
        ("body", "", r"(?i)werkzeug|flask"),
    ]),
    _rule("FastAPI", "framework", ["python", "fastapi"], ["paths-python.txt", "paths-fastapi.txt"], [
        ("header", "server", r"(?i)uvicorn"),
        ("body", "", r"(?i)fastapi|swagger-ui|/openapi\.json"),
    ]),
]

_NAME_INDEX: dict[str, dict] = {r["name"].lower(): r for r in TECH_RULES}

_CANONICAL = {
    "php": "PHP", "laravel": "Laravel", "wordpress": "WordPress", "codeigniter": "CodeIgniter",
    "symfony": "Symfony", "express": "Express", "nextjs": "Next.js", "nestjs": "NestJS",
    "react": "React", "vue": "Vue.js", "angular": "Angular", "go": "Go", "gin": "Gin",
    "echo": "Echo", "fiber": "Fiber", "django": "Django", "flask": "Flask", "fastapi": "FastAPI",
}


def fingerprint(headers: Mapping[str, str] | None = None, body: str | bytes | None = None,
                cookies: Mapping[str, str] | Iterable[str] | None = None) -> list[dict]:
    """Deteksi teknologi. Return list {name, category, confidence, tags, wordlists, evidence}."""
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if isinstance(body, bytes):
        try:
            text = body.decode("utf-8", errors="replace")
        except Exception:
            text = ""
    else:
        text = body or ""
    if text is None:
        text = ""
    if cookies is None:
        cookie_names: dict[str, str] = {}
        raw_cookie = hdrs.get("cookie", "")
        for part in raw_cookie.split(";"):
            if "=" in part:
                k, _, v = part.partition("=")
                cookie_names[k.strip().lower()] = v.strip()
    elif isinstance(cookies, Mapping):
        cookie_names = {str(k).lower(): str(v) for k, v in cookies.items()}
    else:
        cookie_names = {str(k).lower(): "" for k in cookies}

    results: list[dict] = []
    for rule in TECH_RULES:
        hits: list[str] = []
        for source, key, pattern in rule["signals"]:
            if source == "header":
                val = hdrs.get(key.lower(), "")
                if val and re.search(pattern, val):
                    hits.append(f"header {key}: {val[:80]}")
            elif source == "cookie":
                if key.lower() in cookie_names:
                    hits.append(f"cookie {key}")
            elif source == "body":
                if text and re.search(pattern, text):
                    hits.append("body pattern")
        if not hits:
            continue
        strong = any(h.startswith(("header", "cookie")) or "NEXT_DATA" in h for h in hits)
        confidence = "high" if len(hits) >= 2 or (strong and rule["name"] not in ("Django", "PHP", "React", "Vue.js", "Angular", "Go")) else "medium"
        results.append({
            "name": rule["name"],
            "category": rule["category"],
            "confidence": confidence,
            "tags": list(rule["tags"]),
            "wordlists": list(rule["wordlists"]),
            "evidence": hits[:3],
        })
    # React tersirat dari Next.js
    names = {r["name"] for r in results}
    if "Next.js" in names and "React" not in names:
        results.append({"name": "React", "category": "library", "confidence": "medium", "tags": ["node", "react"], "wordlists": ["paths-js.txt"], "evidence": ["implied by Next.js"]})
    return results


def tech_names(techs: Iterable[dict]) -> list[str]:
    return [t["name"] for t in techs]


def template_tags(techs: Iterable[dict]) -> set[str]:
    tags: set[str] = set()
    for t in techs:
        tags.update(t.get("tags") or [])
    return tags


def wordlist_files(techs: Iterable[dict]) -> list[str]:
    files = ["paths-common.txt"]
    for t in techs:
        for w in t.get("wordlists") or []:
            if w not in files:
                files.append(w)
    return files


def resolve_stack_hint(value: str) -> str | None:
    """'php'/'laravel'/'next' dsb → nama teknologi kanonik (untuk CLI)."""
    return _CANONICAL.get((value or "").strip().lower())
