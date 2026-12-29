"""GitHub / secret scanning: regex library + Shannon entropy + allowlist.

Sumber: repo GitHub (API), code search (butuh token), repo lokal, file JS/map,
riwayat git. Nilai secret selalu di-mask pada output/log/report.
"""
from __future__ import annotations

import base64
import json
import math
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable

from ...core.findings import Finding
from ...core.http import HttpClient

SECRET_TYPE_SEVERITY = {
    "aws_access_key": "high",
    "aws_secret_key": "high",
    "google_api_key": "high",
    "github_token": "high",
    "github_pat": "high",
    "gitlab_token": "high",
    "slack_token": "high",
    "slack_webhook": "high",
    "stripe_live_key": "high",
    "twilio_api_key": "medium",
    "sendgrid_api_key": "high",
    "mailgun_api_key": "high",
    "npm_token": "high",
    "pypi_token": "high",
    "openai_api_key": "high",
    "anthropic_api_key": "high",
    "heroku_api_key": "high",
    "azure_storage_connection_string": "high",
    "private_key": "high",
    "database_uri": "high",
    "jwt": "medium",
    "firebase_url": "low",
    "generic_secret": "medium",
}

PLACEHOLDER_WORDS = (
    "example", "sample", "changeme", "change_me", "your_", "your-", "placeholder",
    "dummy", "fake", "redacted", "replace", "insert", "todo", "xxxxxx", "******",
    "test_key", "test-key", "not_a_real", "notareal", "foobar", "abcdef123456",
)

ALLOWLIST_EXACT = {
    "AKIAIOSFODNN7EXAMPLE",
    "AKIAI44QH8DHBEXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
}

_SECRET_PATTERNS: list[dict[str, Any]] = [
    {"type": "private_key", "regex": re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{40,6000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"), "group": 0, "confidence": "high"},
    {"type": "aws_access_key", "regex": re.compile(r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16})\b"), "group": 1, "confidence": "high"},
    {"type": "aws_secret_key", "regex": re.compile(r"(?i)aws.{0,24}?(?:secret|private)[^\n]{0,24}?['\"]([A-Za-z0-9/+=]{40})['\"]"), "group": 1, "confidence": "high"},
    {"type": "google_api_key", "regex": re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "group": 1, "confidence": "high"},
    {"type": "github_pat", "regex": re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"), "group": 1, "confidence": "high"},
    {"type": "github_token", "regex": re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b"), "group": 1, "confidence": "high"},
    {"type": "gitlab_token", "regex": re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,})\b"), "group": 1, "confidence": "high"},
    {"type": "slack_token", "regex": re.compile(r"\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b"), "group": 1, "confidence": "high"},
    {"type": "slack_webhook", "regex": re.compile(r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)"), "group": 1, "confidence": "high"},
    {"type": "stripe_live_key", "regex": re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"), "group": 1, "confidence": "high"},
    {"type": "twilio_api_key", "regex": re.compile(r"(?i)twilio[^\n]{0,30}?\b(SK[0-9a-fA-F]{32})\b"), "group": 1, "confidence": "high"},
    {"type": "sendgrid_api_key", "regex": re.compile(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), "group": 1, "confidence": "high"},
    {"type": "mailgun_api_key", "regex": re.compile(r"\b(key-[0-9a-f]{32})\b"), "group": 1, "confidence": "medium"},
    {"type": "npm_token", "regex": re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), "group": 1, "confidence": "high"},
    {"type": "pypi_token", "regex": re.compile(r"\b(pypi-[A-Za-z0-9_\-]{30,})\b"), "group": 1, "confidence": "high"},
    {"type": "anthropic_api_key", "regex": re.compile(r"\b(sk-ant-(?:api\d{2}-)?[A-Za-z0-9_\-]{32,})\b"), "group": 1, "confidence": "high"},
    {"type": "openai_api_key", "regex": re.compile(r"\b(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,})\b"), "group": 1, "confidence": "medium"},
    {"type": "heroku_api_key", "regex": re.compile(r"(?i)heroku[^\n]{0,24}?['\"]([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['\"]"), "group": 1, "confidence": "medium"},
    {"type": "azure_storage_connection_string", "regex": re.compile(r"(DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]{40,};EndpointSuffix=core\.windows\.net)"), "group": 1, "confidence": "high"},
    {"type": "database_uri", "regex": re.compile(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s:'\"<>]+:[^\s'\"<>@]{3,}@[^\s'\"<>]+)"), "group": 1, "confidence": "high"},
    {"type": "jwt", "regex": re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"), "group": 1, "confidence": "medium"},
    {"type": "firebase_url", "regex": re.compile(r"(https://[a-z0-9\-]+\.firebaseio\.com)"), "group": 1, "confidence": "low"},
    {
        "type": "generic_secret",
        "regex": re.compile(
            r"(?i)(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
            r"private[_-]?key|password|passwd|pwd)\s*[:=]\s*['\"]([^'\"\s]{8,200})['\"]"
        ),
        "group": 1,
        "confidence": "medium",
        "generic": True,
        "entropy_min": 3.0,
    },
    {
        "type": "generic_secret",
        "regex": re.compile(
            r"(?im)^\s*(?:export\s+)?([A-Z][A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|SECRET_KEY|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY))\s*[:=]\s*([^\s'\"#]{8,200})\s*$"
        ),
        "group": 2,
        "confidence": "medium",
        "generic": True,
        "entropy_min": 3.2,
    },
]

_SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z",
    ".mp3", ".mp4", ".avi", ".mov", ".wav", ".woff", ".woff2", ".ttf", ".eot", ".exe", ".dll", ".so", ".dylib",
    ".pyc", ".class", ".jar", ".wasm", ".o", ".a", ".bin", ".lockb",
}
_TEXT_EXT = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map", ".json", ".yaml", ".yml", ".env", ".txt", ".md", ".xml",
    ".conf", ".ini", ".cfg", ".properties", ".php", ".py", ".go", ".rb", ".java", ".html", ".htm", ".sql", ".sh",
    ".toml", ".tf", ".tfvars", ".dockerfile", ".pem", ".key", ".crt", ".log", ".csv", ".tsv", ".vue", ".svelte",
}


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def mask_secret(value: str) -> str:
    if not value:
        return ""
    text = str(value)
    if len(text) <= 10:
        return "•" * min(len(text), 8)
    return f"{text[:4]}…{text[-4:]}"


def _looks_placeholder(value: str) -> bool:
    v = value.strip()
    low = v.lower()
    if v in ALLOWLIST_EXACT:
        return True
    if len(v) < 8:
        return True
    if any(w in low for w in PLACEHOLDER_WORDS):
        return True
    if low.startswith(("$", "{", "<", "%", "env(", "os.environ", "process.env", "getenv", "config.")):
        return True
    if re.fullmatch(r"(.)\1{5,}", v):
        return True
    if re.fullmatch(r"[xX*•\-_.]{8,}", v):
        return True
    if len(set(v)) <= 2:
        return True
    if re.fullmatch(r"\d{8,}", v) and len(set(v)) <= 3:
        return True
    return False


def _line_of(text: str, index: int) -> tuple[int, str]:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end == -1:
        end = len(text)
    line = text[start:end].strip()
    return text.count("\n", 0, index) + 1, line[:300]


def _mask_context(context: str, raw: str) -> str:
    if raw and raw in context:
        return context.replace(raw, mask_secret(raw))
    return context


def scan_text_raw(text: str, source: str = "", location: str = "") -> list[dict[str, Any]]:
    """Scan teks; hasil internal menyertakan ``_raw`` (JANGAN ditampilkan)."""
    if not text:
        return []
    matches: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    # batasi teks sangat besar
    if len(text) > 2_000_000:
        text = text[:2_000_000]
    for spec in _SECRET_PATTERNS:
        try:
            iterator = spec["regex"].finditer(text)
        except re.error:
            continue
        count = 0
        for m in iterator:
            if count > 200:
                break
            try:
                raw = m.group(spec["group"])
            except (IndexError, re.error):
                continue
            if not raw:
                continue
            raw = raw.strip()
            if _looks_placeholder(raw):
                continue
            if spec.get("generic"):
                # konteks assignment: tolak nilai yang jelas bukan secret
                low = raw.lower()
                if low in {"true", "false", "null", "none", "undefined", "required", "optional", "string", "number", "boolean"}:
                    continue
                if raw.startswith(("http://", "https://")) and spec["type"] == "generic_secret":
                    continue
            entropy = round(shannon_entropy(raw), 2)
            if spec.get("entropy_min") and entropy < float(spec["entropy_min"]):
                continue
            line_no, line = _line_of(text, m.start())
            context = _mask_context(line, raw)
            key = (spec["type"], raw if spec["type"] != "generic_secret" else f"{raw}|{context}")
            if key in seen:
                continue
            seen.add(key)
            loc = f"{location}:{line_no}" if location else (f"{source}:{line_no}" if source else f"line:{line_no}")
            matches.append({
                "secret_type": spec["type"],
                "masked": mask_secret(raw),
                "location": loc,
                "source": source,
                "line": line_no,
                "entropy": entropy,
                "confidence": spec.get("confidence", "medium"),
                "severity": SECRET_TYPE_SEVERITY.get(spec["type"], "medium"),
                "context": context,
                "_raw": raw,
            })
            count += 1
    return matches


def scan_text(text: str, source: str = "", location: str = "") -> list[dict[str, Any]]:
    """Versi publik: tanpa nilai raw secret."""
    return [{k: v for k, v in m.items() if k != "_raw"} for m in scan_text_raw(text, source, location)]


def _is_scannable_file(path: Path, size: int, max_bytes: int) -> bool:
    if size <= 0 or size > max_bytes:
        return False
    ext = path.suffix.lower()
    if ext in _SKIP_EXT:
        return False
    if ext and ext not in _TEXT_EXT:
        # file tanpa ekstensi atau ekstensi tak dikenal: coba bila kecil & tampak teks
        try:
            with open(path, "rb") as fh:
                chunk = fh.read(1024)
            if b"\x00" in chunk:
                return False
        except OSError:
            return False
    return True


def scan_files(root: str | Path, *, max_file_bytes: int = 1_000_000, max_files: int = 5000,
               exclude_dirs: set[str] | None = None, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Scan file di direktori lokal (menolak folder dependensi besar secara default)."""
    root = Path(root)
    exclude = exclude_dirs if exclude_dirs is not None else {"node_modules", ".venv", "venv", "__pycache__", "dist", "build", "vendor", ".git", ".next", "target"}
    matches: list[dict] = []
    files_scanned = 0
    if not root.exists():
        return {"matches": [], "files_scanned": 0, "error": f"path tidak ditemukan: {root}"}
    paths: list[Path] = [root] if root.is_file() else []
    if root.is_dir():
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in exclude]
            for fn in filenames:
                paths.append(Path(dirpath) / fn)
                if len(paths) > max_files * 2:
                    break
            if len(paths) > max_files * 2:
                break
    for path in paths[:max_files]:
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if not _is_scannable_file(path, size, max_file_bytes):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        files_scanned += 1
        rel = str(path.relative_to(root)) if root.is_dir() else path.name
        matches.extend(scan_text_raw(text, source=rel, location=rel))
    if log:
        log(f"  secret scan lokal: {files_scanned} file, {len(matches)} kandidat")
    return {"matches": matches, "files_scanned": files_scanned}


def scan_git_history(repo: str | Path, *, max_commits: int = 200) -> dict[str, Any]:
    """Scan baris yang ditambahkan pada riwayat git (git log -p)."""
    repo = str(repo)
    try:
        proc = subprocess.run(
            ["git", "-C", repo, "log", "-p", "--no-color", "--unified=0", f"-n{int(max_commits)}", "--", "."],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"matches": [], "commits_scanned": 0, "error": f"git tidak tersedia/gagal: {exc}"}
    if proc.returncode != 0:
        return {"matches": [], "commits_scanned": 0, "error": proc.stderr.strip()[:300] or "bukan repo git"}
    commit = "unknown"
    current_file = ""
    commits: set[str] = set()
    matches: list[dict] = []
    chunk: list[str] = []
    chunk_meta = ("", "")

    def flush() -> None:
        if chunk:
            text = "\n".join(chunk)
            for m in scan_text_raw(text, source=current_file, location=f"git:{commit[:10]}:{current_file}"):
                m["commit"] = commit
                m["file"] = current_file
                matches.append(m)
            chunk.clear()

    for line in proc.stdout.splitlines():
        if line.startswith("commit ") and re.match(r"^commit [0-9a-f]{7,}", line):
            flush()
            commit = line.split()[1]
            commits.add(commit)
        elif line.startswith("+++ b/"):
            flush()
            current_file = line[6:].strip()
        elif line.startswith("@@") or line.startswith("diff --git") or line.startswith("+++") or line.startswith("---"):
            flush()
        elif line.startswith("+") and not line.startswith("+++"):
            chunk.append(line[1:])
    flush()
    # dedupe
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for m in matches:
        key = (m["secret_type"], m["location"], m["masked"])
        if key not in seen:
            seen.add(key)
            unique.append(m)
    return {"matches": unique, "commits_scanned": len(commits)}


def matches_to_findings(matches: Iterable[dict], target: str, module: str = "osint/secrets") -> list[Finding]:
    findings: list[Finding] = []
    for m in matches:
        ev = (
            f"Tipe: {m['secret_type']}\nNilai (masked): {m['masked']}\nLokasi: {m['location']}\n"
            f"Entropy: {m['entropy']}\nConfidence: {m['confidence']}\nKonteks: {m['context']}"
        )
        findings.append(Finding(
            target=target,
            module=module,
            name=f"Secret terekspos: {m['secret_type']}",
            severity=m.get("severity", "medium"),
            confidence=m.get("confidence", "medium"),
            evidence=ev,
            remediation=(
                "Rotasi/revoke secret tersebut, hapus dari source code dan riwayat git (git filter-repo/BFG), "
                "pindahkan ke secret manager/env terenkripsi, dan audit akses yang sudah terjadi."
            ),
            cwe="CWE-798",
            cvss=8.1 if m.get("severity") == "high" else 5.3,
            meta={"secret_type": m["secret_type"], "masked": m["masked"], "location": m["location"], "entropy": m["entropy"]},
        ))
    return findings


# --------------------------------------------------------------------------
# GitHub API
# --------------------------------------------------------------------------
def _gh_headers(token: str = "") -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Goods-Eye/2.0",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


async def _gh_json(client: HttpClient, url: str, token: str = "", params: dict | None = None) -> Any:
    try:
        resp = await client.get(url, headers=_gh_headers(token), params=params, allow_out_of_scope=True)
    except Exception:
        return None
    if resp.status_code != 200:
        return None
    try:
        return resp.json()
    except ValueError:
        return None


def _scan_blob_paths(tree: list[dict], max_files: int = 80) -> list[dict]:
    candidates: list[dict] = []
    for node in tree:
        if not isinstance(node, dict) or node.get("type") != "blob":
            continue
        path = str(node.get("path") or "")
        size = int(node.get("size") or 0)
        ext = Path(path).suffix.lower()
        if size <= 0 or size > 300_000 or ext in _SKIP_EXT:
            continue
        if ext in _TEXT_EXT or Path(path).name.lower() in (".env", "dockerfile", "makefile") or ext == "":
            candidates.append({"path": path, "size": size, "ext": ext})
    # prioritaskan file yang sering memuat secret
    def score(item: dict) -> int:
        p = item["path"].lower()
        s = 0
        if p.endswith((".env", ".js", ".map", ".json", ".yaml", ".yml", ".conf", ".ini", ".properties", ".tf", ".pem", ".key")):
            s -= 10
        if "config" in p or "secret" in p or "credential" in p or ".env" in p:
            s -= 5
        if p.endswith((".md", ".txt", ".lock")):
            s += 5
        return s

    candidates.sort(key=score)
    return candidates[:max_files]


async def scan_repo_api(client: HttpClient, full_name: str, *, token: str = "", branch: str | None = None,
                        max_files: int = 80, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Scan repo GitHub via Git Trees + Contents API (tanpa clone)."""
    repo_info = await _gh_json(client, f"https://api.github.com/repos/{full_name}", token)
    if not isinstance(repo_info, dict):
        return {"repo": full_name, "matches": [], "error": "repo tidak dapat diakses (privat/rate limit)"}
    branch = branch or repo_info.get("default_branch") or "main"
    tree_data = await _gh_json(client, f"https://api.github.com/repos/{full_name}/git/trees/{branch}", token, {"recursive": "1"})
    tree = (tree_data or {}).get("tree") or []
    candidates = _scan_blob_paths(tree, max_files=max_files)
    matches: list[dict] = []
    scanned = 0
    for item in candidates:
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/{item['path']}"
        try:
            resp = await client.get(raw_url, allow_out_of_scope=True, timeout=15.0)
        except Exception:
            continue
        if resp.status_code != 200:
            continue
        scanned += 1
        loc = f"{full_name}@{branch}:{item['path']}"
        matches.extend(scan_text_raw(resp.text, source=full_name, location=loc))
    if log:
        log(f"  repo {full_name}@{branch}: {scanned}/{len(candidates)} file dipindai, {len(matches)} kandidat secret")
    return {"repo": full_name, "branch": branch, "files_scanned": scanned, "matches": matches}


async def scan_code_search(client: HttpClient, query: str, token: str, *, limit: int = 30,
                           log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """GitHub code search (butuh token)."""
    if not token:
        return {"matches": [], "note": "code search membutuhkan GitHub token", "total": 0}
    data = await _gh_json(client, "https://api.github.com/search/code", token, {"q": query, "per_page": str(min(limit, 100))})
    if not isinstance(data, dict):
        return {"matches": [], "note": "code search gagal (token/rate limit)", "total": 0}
    matches: list[dict] = []
    for item in (data.get("items") or [])[:limit]:
        repo = (item.get("repository") or {}).get("full_name") or "?"
        path = item.get("path") or "?"
        html_url = item.get("html_url") or ""
        # text_matches hanya tersedia dengan Accept khusus; scan nama path + snippet bila ada
        snippet = ""
        for tm in item.get("text_matches") or []:
            snippet += tm.get("fragment") or ""
        if snippet:
            matches.extend(scan_text_raw(snippet, source=repo, location=f"{repo}:{path}"))
        else:
            matches.append({
                "secret_type": "code_search_hit", "masked": "•", "location": f"{repo}:{path}",
                "source": repo, "line": 0, "entropy": 0.0, "confidence": "low", "severity": "info",
                "context": f"kecocokan code search: {html_url}", "_raw": "",
            })
    if log:
        log(f"  code search '{query}': {data.get('total_count', 0)} hasil, {len(matches)} kandidat")
    return {"matches": matches, "total": int(data.get("total_count") or 0)}


async def verify_github_token(client: HttpClient, raw_token: str) -> dict[str, Any]:
    """Liveness check read-only (opsional): GET /user dengan token."""
    if not raw_token:
        return {"checked": False, "reason": "token kosong"}
    try:
        resp = await client.get("https://api.github.com/user", headers=_gh_headers(raw_token), allow_out_of_scope=True)
    except Exception as exc:
        return {"checked": False, "reason": f"request gagal: {exc}"}
    if resp.status_code == 200:
        try:
            login = resp.json().get("login")
        except ValueError:
            login = None
        return {"checked": True, "valid": True, "detail": f"token aktif (user: {login})"}
    if resp.status_code == 401:
        return {"checked": True, "valid": False, "detail": "token tidak valid/revoked"}
    return {"checked": False, "reason": f"HTTP {resp.status_code}"}


async def run_github_osint(client: HttpClient, *, org: str | None = None, repo: str | None = None,
                           query: str | None = None, token: str = "", scan_js: bool = True,
                           code_query: str | None = None, max_repos: int = 5, verify: bool = False,
                           log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Orkestrasi OSINT GitHub: repo org/repo/query + code search + optional liveness."""
    matches: list[dict] = []
    notes: list[str] = []
    repos: list[str] = []
    if repo:
        repos.append(repo)
    if org:
        data = await _gh_json(client, f"https://api.github.com/orgs/{org}/repos", token, {"per_page": str(max_repos), "sort": "updated"})
        if isinstance(data, list):
            repos.extend([r.get("full_name") for r in data if isinstance(r, dict) and r.get("full_name")])
        else:
            notes.append(f"org '{org}' tidak dapat diakses atau tidak ada")
    if query:
        data = await _gh_json(client, "https://api.github.com/search/repositories", token, {"q": query, "per_page": str(max_repos)})
        if isinstance(data, dict):
            repos.extend([r.get("full_name") for r in data.get("items") or [] if isinstance(r, dict) and r.get("full_name")])
        else:
            notes.append(f"pencarian repo '{query}' gagal/rate limit")
    repos = list(dict.fromkeys(repos))[:max_repos]
    repo_results: list[dict] = []
    for full_name in repos:
        res = await scan_repo_api(client, full_name, token=token, log=log, max_files=80 if scan_js else 40)
        repo_results.append({"repo": full_name, "files_scanned": res.get("files_scanned", 0), "matches": len(res.get("matches") or []), "error": res.get("error")})
        matches.extend(res.get("matches") or [])
    if code_query:
        cs = await scan_code_search(client, code_query, token, log=log)
        matches.extend(cs.get("matches") or [])
        if cs.get("note"):
            notes.append(cs["note"])
    if not token:
        notes.append("tanpa GitHub token: rate limit API rendah dan code search tidak tersedia")
    verifications: dict[str, dict] = {}
    if verify:
        seen_raw: set[str] = set()
        for m in matches:
            raw = m.get("_raw") or ""
            if m.get("secret_type") == "github_token" and raw and raw not in seen_raw:
                seen_raw.add(raw)
                res = await verify_github_token(client, raw)
                verifications[m["masked"]] = res
        if matches and not verifications:
            notes.append("verifikasi liveness hanya diimplementasikan untuk GitHub token")
    # dedupe final
    seen: set[tuple[str, str, str]] = set()
    unique: list[dict] = []
    for m in matches:
        key = (m["secret_type"], m["location"], m["masked"])
        if key not in seen:
            seen.add(key)
            unique.append(m)
    return {"repos": repo_results, "matches": unique, "notes": notes, "verifications": verifications, "code_search": code_query}


def public_matches(matches: Iterable[dict]) -> list[dict]:
    return [{k: v for k, v in m.items() if k != "_raw"} for m in matches]
