"""Software Composition Analysis (SCA): deteksi manifest/lockfile → query OSV.dev → CVE/advisory.

Didukung: composer.json/lock, package.json/lock, yarn.lock, pnpm-lock.yaml,
go.mod/go.sum, requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock.
Semua panggilan jaringan memakai httpx async dan gagal dengan anggun (degradasi).
"""
from __future__ import annotations

import asyncio
import json
import math
import os
import re
import tomllib
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote

import httpx
import yaml

from ...core.findings import Finding

OSV_API_BASE = "https://api.osv.dev"
EXCLUDE_DIRS = {
    "node_modules", ".venv", "venv", "env", ".git", "vendor", "dist", "build", "target",
    "__pycache__", ".tox", ".mypy_cache", ".next", ".nuxt", "bower_components", "site-packages",
    ".pytest_cache", "coverage", ".idea", ".vscode",
}
EXACT_VERSION_RE = re.compile(r"^v?\d+(?:\.\d+){0,3}(?:[-+._][0-9A-Za-z.-]+)?$")
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*(.*)$")
_SKIP_NPM_PREFIXES = ("file:", "git", "github:", "http:", "https:", "workspace:", "link:", "npm:", "portal:", "patch:", "catalog:")


# ---------------------------------------------------------------------------
# Helpers versi
# ---------------------------------------------------------------------------
def constraint_to_version(spec: str | None) -> str | None:
    """Ubah constraint semver/PEP 440 sederhana menjadi satu versi konkret untuk query OSV."""
    if spec is None:
        return None
    s = str(spec).strip().strip("\"'")
    if not s or s in ("*", "latest", "any", "x"):
        return None
    # ambil alternatif pertama
    for sep in ("||", "|"):
        if sep in s:
            s = s.split(sep, 1)[0].strip()
    # buang bagian setelah koma / spasi (range) kecuali prerelease
    first = re.split(r"\s*,\s*|\s+", s)[0].strip()
    first = first.lstrip("^~=<>!").strip()
    if not first or first in ("*", "latest", "x", "X"):
        return None
    # wildcard: 1.2.x / 1.x
    if re.search(r"(?i)(?:^|\.)[x*](?:$|\.)", first):
        first = re.sub(r"(?i)(?:^|\.)[x*](?=$|\.)", ".0", first)
        first = re.sub(r"(?i)(?:^|\.)[x*]$", "", first)
        if not first:
            return None
    m = re.match(r"^v?(\d+(?:\.\d+)*)(.*)$", first)
    if not m:
        return None
    nums = m.group(1).split(".")
    while len(nums) < 3:
        nums.append("0")
    base = ".".join(nums[:3]) + m.group(2)
    return base


def _clean_go_version(raw: str) -> str | None:
    v = str(raw or "").strip().rstrip(",")
    if not v:
        return None
    v = v.split("/go.mod")[0]
    return v if re.match(r"^v\d", v) else None


# ---------------------------------------------------------------------------
# Parser manifest
# ---------------------------------------------------------------------------
def _pkg(name: str, version: str | None, ecosystem: str) -> dict[str, str] | None:
    name = str(name or "").strip()
    version = str(version or "").strip()
    if not name or not version:
        return None
    return {"name": name, "version": version, "ecosystem": ecosystem}


def parse_composer_lock(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for key in ("packages", "packages-dev"):
        for item in data.get(key) or []:
            if isinstance(item, dict) and item.get("name") and item.get("version"):
                out.append(_pkg(item["name"], str(item["version"]).lstrip("v") if re.match(r"^v\d", str(item["version"])) else item["version"], "Packagist"))
    return [p for p in out if p]


def parse_composer_json(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for key in ("require", "require-dev"):
        for name, spec in (data.get(key) or {}).items():
            if not name or name == "php" or name.startswith(("ext-", "lib-", "composer-")) or "/" not in name:
                continue
            version = constraint_to_version(str(spec))
            if version:
                out.append(_pkg(name, version, "Packagist"))
    return [p for p in out if p]


def parse_package_lock(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []

    def walk_deps(deps: Any) -> None:
        if not isinstance(deps, dict):
            return
        for name, info in deps.items():
            if isinstance(info, dict):
                version = info.get("version")
                if version and not info.get("link"):
                    out.append(_pkg(name, str(version), "npm"))
                walk_deps(info.get("dependencies"))

    if isinstance(data.get("packages"), dict):
        for key, info in data["packages"].items():
            if not isinstance(info, dict) or not key or info.get("link"):
                continue
            if "node_modules/" not in key:
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            if name and version:
                out.append(_pkg(name, str(version), "npm"))
    elif isinstance(data.get("dependencies"), dict):
        walk_deps(data["dependencies"])
    return [p for p in out if p]


def parse_package_json(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(key) or {}).items():
            spec_s = str(spec or "").strip()
            if not name or spec_s.lower().startswith(_SKIP_NPM_PREFIXES):
                continue
            version = constraint_to_version(spec_s)
            if version:
                out.append(_pkg(name, version, "npm"))
    return [p for p in out if p]


def _split_yarn_header(header: str) -> tuple[str, str] | None:
    header = header.strip().strip('"').rstrip(":").strip()
    if not header:
        return None
    first = header.split(",")[0].strip().strip('"')
    if first.startswith("@"):
        idx = first.find("@", 1)
        if idx <= 0:
            return None
        return first[:idx], first[idx + 1:]
    if "@" not in first:
        return None
    name, _, rng = first.partition("@")
    return name, rng


def parse_yarn_lock(path: Path) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    current: str | None = None
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace():
            parsed = _split_yarn_header(line)
            current = parsed[0] if parsed else None
            continue
        if current:
            m = re.match(r'^\s+version\s+"?([^"\s]+)"?\s*$', line)
            if m:
                out.append(_pkg(current, m.group(1), "npm"))
                current = None
    return [p for p in out if p]


def parse_pnpm_lock(path: Path) -> list[dict[str, str]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    data = yaml.safe_load(text)
    out: list[dict[str, str]] = []
    if isinstance(data, dict) and isinstance(data.get("packages"), dict):
        for key in data["packages"].keys():
            k = str(key).strip().lstrip("/")
            k = k.split("(", 1)[0]
            if not k:
                continue
            if k.startswith("@"):
                if "@" not in k[1:]:
                    continue
                name, version = k.rsplit("@", 1)
            elif "@" in k:
                name, version = k.rsplit("@", 1)
            else:
                name, _, version = k.rpartition("/")
            if re.match(r"^\d", version):
                out.append(_pkg(name, version, "npm"))
    return [p for p in out if p]


def parse_go_mod(path: Path) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    in_require = False
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if line.startswith("require ("):
            in_require = True
            rest = line[len("require ("):].strip().rstrip(")")
            line = rest
            if not line:
                continue
        elif in_require and line == ")":
            in_require = False
            continue
        elif line.startswith("require "):
            parts = line.split()
            if len(parts) >= 3:
                v = _clean_go_version(parts[2])
                if v:
                    out.append(_pkg(parts[1], v, "Go"))
            continue
        elif in_require:
            parts = line.split()
            if len(parts) >= 2:
                v = _clean_go_version(parts[1])
                if v:
                    out.append(_pkg(parts[0], v, "Go"))
    return [p for p in out if p]


def parse_go_sum(path: Path) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = raw.split()
        if len(parts) < 2:
            continue
        v = _clean_go_version(parts[1])
        if not v:
            continue
        # go.sum mencatat "<mod> <ver>" dan "<mod> <ver>/go.mod" untuk versi yang sama
        key = (parts[0], v)
        if key in seen:
            continue
        seen.add(key)
        pkg = _pkg(parts[0], v, "Go")
        if pkg:
            out.append(pkg)
    return out


def _parse_requirement_line(line: str) -> dict[str, str] | None:
    s = line.strip()
    if not s or s.startswith(("#", "-", "--")):
        return None
    s = s.split(" #", 1)[0].split(";", 1)[0].strip()
    if "://" in s or s.startswith(("git+", "http:", "https:", "file:", ".")):
        return None
    m = _REQ_RE.match(s)
    if not m:
        return None
    name, spec = m.group(1), m.group(2).strip()
    if not name:
        return None
    version = constraint_to_version(spec)
    if not version:
        return None
    norm = re.sub(r"[-_.]+", "-", name).lower()
    return _pkg(norm, version, "PyPI")


def parse_requirements_txt(path: Path) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        p = _parse_requirement_line(line)
        if p:
            out.append(p)
    return out


def parse_pyproject_toml(path: Path) -> list[dict[str, str]]:
    data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    project = data.get("project") or {}
    deps: list[str] = []
    if isinstance(project.get("dependencies"), list):
        deps.extend(str(x) for x in project["dependencies"])
    for group in (project.get("optional-dependencies") or {}).values():
        if isinstance(group, list):
            deps.extend(str(x) for x in group)
    poetry = (data.get("tool") or {}).get("poetry") or {}
    if isinstance(poetry.get("dependencies"), dict):
        deps.extend(f"{k}{v if isinstance(v, str) else ''}" for k, v in poetry["dependencies"].items())
    for group in (poetry.get("group") or {}).values():
        if isinstance(group, dict) and isinstance(group.get("dependencies"), dict):
            deps.extend(f"{k}{v if isinstance(v, str) else ''}" for k, v in group["dependencies"].items())
    skip_poetry = {"python", "pip"}
    for line in deps:
        p = _parse_requirement_line(line)
        if p and p["name"] not in skip_poetry:
            out.append(p)
    return out


def parse_pipfile_lock(path: Path) -> list[dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            if not isinstance(info, dict):
                continue
            version = str(info.get("version") or "").lstrip("=")
            if not version:
                continue
            v = constraint_to_version(version)
            if v:
                out.append(_pkg(re.sub(r"[-_.]+", "-", name).lower(), v, "PyPI"))
    return [p for p in out if p]


def parse_poetry_lock(path: Path) -> list[dict[str, str]]:
    data = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    out: list[dict[str, str]] = []
    for item in data.get("package") or []:
        if isinstance(item, dict) and item.get("name") and item.get("version"):
            out.append(_pkg(re.sub(r"[-_.]+", "-", item["name"]).lower(), str(item["version"]), "PyPI"))
    return [p for p in out if p]


MANIFEST_PARSERS: dict[str, Callable[[Path], list[dict[str, str]]]] = {
    "composer.lock": parse_composer_lock,
    "composer.json": parse_composer_json,
    "package-lock.json": parse_package_lock,
    "npm-shrinkwrap.json": parse_package_lock,
    "package.json": parse_package_json,
    "yarn.lock": parse_yarn_lock,
    "pnpm-lock.yaml": parse_pnpm_lock,
    "go.mod": parse_go_mod,
    "go.sum": parse_go_sum,
    "requirements.txt": parse_requirements_txt,
    "pyproject.toml": parse_pyproject_toml,
    "Pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_poetry_lock,
}


def parse_manifest_file(path: Path) -> list[dict[str, str]]:
    parser = MANIFEST_PARSERS.get(path.name)
    if parser is None:
        # requirements-*.txt / *requirements.txt
        if path.name.endswith(".txt") and "requirements" in path.name.lower():
            parser = parse_requirements_txt
        else:
            return []
    try:
        items = parser(path)
    except (OSError, ValueError, json.JSONDecodeError, yaml.YAMLError, tomllib.TOMLDecodeError):
        return []
    return [p for p in items if p]


def collect_packages(root: str | Path) -> dict[str, Any]:
    """Telusuri repo/direktori, kembalikan manifest & paket unik."""
    root_path = Path(root)
    manifests: list[dict[str, Any]] = []
    packages: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    if not root_path.exists():
        return {"manifests": [], "packages": [], "errors": [f"path tidak ditemukan: {root}"]}
    files: list[Path] = []
    if root_path.is_file():
        files = [root_path]
    else:
        for dirpath, dirnames, filenames in os.walk(root_path):
            dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
            for fn in sorted(filenames):
                if fn in MANIFEST_PARSERS or (fn.endswith(".txt") and "requirements" in fn.lower()):
                    files.append(Path(dirpath) / fn)
    for path in files:
        if not (path.name in MANIFEST_PARSERS or (path.name.endswith(".txt") and "requirements" in path.name.lower())):
            continue
        rel = path.relative_to(root_path).as_posix() if root_path.is_dir() else path.name
        items = parse_manifest_file(path)
        manifests.append({"file": rel, "kind": path.name, "packages": len(items)})
        for item in items:
            key = (item["ecosystem"], item["name"], item["version"])
            if key in seen:
                continue
            seen.add(key)
            packages.append({**item, "manifest": rel})
    return {"manifests": manifests, "packages": packages, "errors": []}


# ---------------------------------------------------------------------------
# OSV normalization & CVSS
# ---------------------------------------------------------------------------
def _roundup(value: float) -> float:
    return math.ceil(round(value * 10, 6)) / 10.0


def cvss3_base_score(vector: str) -> float | None:
    """Hitung base score CVSS v3.x dari vektor (best-effort)."""
    if not vector or "CVSS:3" not in str(vector):
        return None
    metrics: dict[str, str] = {}
    for part in str(vector).split("/"):
        if ":" in part:
            k, _, v = part.partition(":")
            metrics[k] = v
    try:
        scope = metrics.get("S", "U")
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[metrics.get("AV", "N")]
        ac = {"L": 0.77, "H": 0.44}[metrics.get("AC", "L")]
        if scope == "C":
            pr_table = {"N": 0.85, "L": 0.68, "H": 0.5}
        else:
            pr_table = {"N": 0.85, "L": 0.62, "H": 0.27}
        pr = pr_table[metrics.get("PR", "N")]
        ui = {"N": 0.85, "R": 0.62}[metrics.get("UI", "N")]
        cia = {"H": 0.56, "L": 0.22, "N": 0.0}
        c = cia[metrics.get("C", "N")]
        i = cia[metrics.get("I", "N")]
        a = cia[metrics.get("A", "N")]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "C":
        return _roundup(min(1.08 * (impact + exploitability), 10.0))
    return _roundup(min(impact + exploitability, 10.0))


def score_to_severity(score: float | None) -> str:
    if score is None:
        return "medium"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def _parse_cvss_from_vuln(vuln: dict[str, Any]) -> tuple[float | None, str | None]:
    vector = ""
    for sev in vuln.get("severity") or []:
        if isinstance(sev, dict) and sev.get("score"):
            vector = str(sev["score"])
            break
    score = None
    if vector.startswith("CVSS:3") or "CVSS:3" in vector:
        score = cvss3_base_score(vector)
    if score is None:
        # database_specific.cvss bisa berupa skor/vektor
        db = vuln.get("database_specific") or {}
        ds = db.get("cvss")
        if isinstance(ds, (int, float)):
            score = float(ds)
        elif isinstance(ds, str) and "CVSS:3" in ds:
            score = cvss3_base_score(ds)
    if score is None:
        for key in ("cvss3", "cvss_v3", "cvss"):
            val = (vuln.get("database_specific") or {}).get(key)
            if isinstance(val, (int, float)):
                score = float(val)
                break
    return (round(score, 1) if score is not None else None), (vector or None)


def _vuln_fixed_versions(vuln: dict[str, Any], package_name: str = "") -> list[str]:
    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        if not isinstance(aff, dict):
            continue
        pkg = (aff.get("package") or {}).get("name") or ""
        if package_name and pkg and pkg.lower() != package_name.lower():
            continue
        for rng in aff.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for ev in rng.get("events") or []:
                if isinstance(ev, dict) and ev.get("fixed") and ev["fixed"] not in fixed:
                    fixed.append(str(ev["fixed"]))
    return fixed[:12]


def normalize_vuln(raw: dict[str, Any], package_name: str = "") -> dict[str, Any]:
    score, vector = _parse_cvss_from_vuln(raw)
    db = raw.get("database_specific") or {}
    severity = score_to_severity(score) if score is not None else None
    db_sev = str(db.get("severity") or "").strip().lower()
    if db_sev:
        mapped = {"moderate": "medium", "important": "high", "critical": "critical", "high": "high", "medium": "medium", "low": "low"}.get(db_sev)
        if mapped and (severity is None or score is None):
            severity = mapped
    if severity is None:
        severity = "medium"
    aliases = [str(a) for a in (raw.get("aliases") or [])]
    cves = [a for a in aliases if a.startswith("CVE-")] or ([raw["id"]] if str(raw.get("id", "")).startswith("CVE-") else [])
    refs: list[str] = []
    for r in raw.get("references") or []:
        if isinstance(r, dict) and r.get("url") and r["url"] not in refs:
            refs.append(str(r["url"]))
    cwes = [str(c) for c in (db.get("cwe_ids") or []) if c]
    return {
        "id": str(raw.get("id") or ""),
        "aliases": aliases,
        "cves": cves,
        "summary": str(raw.get("summary") or "")[:300],
        "details": str(raw.get("details") or "")[:3000],
        "severity": severity,
        "cvss": score,
        "cvss_vector": vector,
        "fixed_versions": _vuln_fixed_versions(raw, package_name),
        "references": refs[:12],
        "published": raw.get("published"),
        "modified": raw.get("modified"),
        "cwe_ids": cwes,
    }


# ---------------------------------------------------------------------------
# Query OSV
# ---------------------------------------------------------------------------
async def query_osv(
    packages: list[dict[str, str]],
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    api_base: str = OSV_API_BASE,
    timeout: float = 30.0,
    concurrency: int = 5,
    chunk_size: int = 100,
    fetch_details: bool = True,
) -> dict[str, Any]:
    """Query batch ke OSV.dev; kembalikan hasil per paket yang terdampak."""
    result: dict[str, Any] = {"ok": True, "error": "", "queried": 0, "results": [], "api_base": api_base}
    if not packages:
        return result
    base = api_base.rstrip("/")
    headers = {"User-Agent": "GoodsEye/2.0 (SCA; https://github.com/goodseye)", "Accept": "application/json"}
    try:
        async with httpx.AsyncClient(timeout=timeout, transport=transport, headers=headers) as client:
            hits: list[tuple[dict[str, str], list[str]]] = []
            for start in range(0, len(packages), max(1, int(chunk_size))):
                chunk = packages[start:start + max(1, int(chunk_size))]
                payload = {"queries": [
                    {"version": p["version"], "package": {"name": p["name"], "ecosystem": p["ecosystem"]}}
                    for p in chunk
                ]}
                resp = await client.post(f"{base}/v1/querybatch", json=payload)
                resp.raise_for_status()
                data = resp.json()
                result["queried"] += len(chunk)
                batch_results = data.get("results") or []
                for i, pkg in enumerate(chunk):
                    entry = batch_results[i] if i < len(batch_results) and isinstance(batch_results[i], dict) else {}
                    ids = [str(v.get("id")) for v in (entry.get("vulns") or []) if isinstance(v, dict) and v.get("id")]
                    if ids:
                        hits.append((pkg, ids))
            # detail tiap advisory unik
            unique_ids: list[str] = []
            for _, ids in hits:
                for vid in ids:
                    if vid not in unique_ids:
                        unique_ids.append(vid)
            details: dict[str, dict[str, Any]] = {}
            if fetch_details and unique_ids:
                sem = asyncio.Semaphore(max(1, int(concurrency)))

                async def fetch_one(vid: str) -> None:
                    async with sem:
                        try:
                            r = await client.get(f"{base}/v1/vulns/{quote(vid, safe='')}")
                            if r.status_code == 200:
                                d = r.json()
                                if isinstance(d, dict):
                                    details[vid] = d
                        except Exception:  # noqa: BLE001
                            return

                await asyncio.gather(*(fetch_one(v) for v in unique_ids))
            for pkg, ids in hits:
                vulns = []
                for vid in ids:
                    raw = details.get(vid) or {"id": vid}
                    vulns.append(normalize_vuln(raw, package_name=pkg["name"]))
                vulns.sort(key=lambda v: -(v.get("cvss") or 0))
                result["results"].append({**pkg, "vulnerabilities": vulns})
    except httpx.HTTPError as exc:
        result.update({"ok": False, "error": f"OSV.dev tidak dapat dihubungi: {str(exc)[:200]}", "results": []})
    except Exception as exc:  # noqa: BLE001
        result.update({"ok": False, "error": f"query OSV gagal: {str(exc)[:200]}", "results": []})
    return result


async def scan_manifests(
    root: str | Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    query: bool = True,
    timeout: float = 30.0,
    api_base: str = OSV_API_BASE,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Kumpulkan paket dari manifest lalu query OSV (bila query=True)."""
    collected = collect_packages(root)
    packages = collected["packages"]
    report: dict[str, Any] = {
        "root": str(root), "manifests": collected["manifests"], "packages": packages,
        "package_count": len(packages), "errors": collected["errors"],
        "query": None, "results": [], "ok": True, "error": "",
    }
    if log:
        log(f"  SCA: {len(collected['manifests'])} manifest, {len(packages)} paket unik")
    if query and packages:
        q = await query_osv(packages, transport=transport, timeout=timeout, api_base=api_base)
        report["query"] = {k: v for k, v in q.items() if k != "results"}
        report["results"] = q.get("results") or []
        report["ok"] = bool(q.get("ok"))
        report["error"] = q.get("error") or ""
        if log:
            if report["ok"]:
                n = sum(len(r.get("vulnerabilities") or []) for r in report["results"])
                log(f"  SCA: {len(report['results'])} paket terdampak, {n} advisory (OSV.dev)")
            else:
                log(f"  SCA: {report['error']}")
    return report


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------
def sca_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for item in report.get("results") or []:
        pkg = item.get("name") or ""
        version = item.get("version") or ""
        ecosystem = item.get("ecosystem") or ""
        manifest = item.get("manifest") or ""
        for vuln in item.get("vulnerabilities") or []:
            vid = vuln.get("id") or ""
            aliases = [a for a in (vuln.get("aliases") or []) if a != vid]
            fixed = vuln.get("fixed_versions") or []
            severity = vuln.get("severity") or "medium"
            cwe = (vuln.get("cwe_ids") or [""])[0] if vuln.get("cwe_ids") else ""
            summary = vuln.get("summary") or ""
            details = (vuln.get("details") or "")[:900]
            refs = "\n".join(f"- {u}" for u in (vuln.get("references") or [])[:6])
            evidence = (
                f"Paket: {pkg} {version} ({ecosystem})\n"
                f"Manifest: {manifest or '-'}\n"
                f"Advisory: {vid}" + (f" (alias: {', '.join(aliases[:6])})" if aliases else "") + "\n"
                f"Severity OSV: {severity}" + (f" · CVSS {vuln.get('cvss')}" if vuln.get("cvss") is not None else "") + "\n"
                f"Ringkasan: {summary or '-'}\n"
                f"Versi diperbaiki: {', '.join(fixed) if fixed else 'belum tersedia di advisory'}\n"
                + (f"Detail: {details}\n" if details else "")
                + (f"Referensi:\n{refs}" if refs else "")
            )
            remediation = (
                f"Upgrade {pkg} ke versi yang diperbaiki ({', '.join(fixed[:4])})." if fixed
                else f"Pantau advisory {vid}; upgrade {pkg} ke versi terbaru yang belum terdampak atau terapkan mitigasi vendor."
            )
            findings.append(Finding(
                target=target, module="source/sca",
                name=f"Dependensi rentan: {pkg} {version} — {vid}",
                severity=severity, confidence="high", evidence=evidence, remediation=remediation,
                cwe=cwe or "CWE-1104", cvss=vuln.get("cvss"),
                meta={
                    "package": pkg, "version": version, "ecosystem": ecosystem, "manifest": manifest,
                    "vuln_id": vid, "aliases": aliases[:10], "fixed_versions": fixed[:10],
                    "references": (vuln.get("references") or [])[:10], "severity": severity,
                },
            ))
    return findings
