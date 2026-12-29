"""Schema template + konversi subset template gaya Nuclei."""
from __future__ import annotations

import copy
from typing import Any

import yaml

from ..core.templates import TemplateError, normalize_template, validate_template

__all__ = ["TemplateError", "normalize_template", "validate_template", "load_yaml", "from_nuclei"]


def load_yaml(text: str) -> Any:
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise TemplateError(f"YAML tidak valid: {exc}") from exc


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _convert_raw_request(raw: str, default_headers: dict | None = None) -> dict | None:
    """Konversi raw HTTP request gaya Nuclei menjadi bentuk native (subset)."""
    lines = raw.replace("\r\n", "\n").split("\n")
    if not lines:
        return None
    first = lines[0].strip().split()
    if len(first) < 2:
        return None
    method = first[0].upper()
    target = first[1]
    headers: dict[str, str] = {}
    body_lines: list[str] = []
    in_body = False
    for line in lines[1:]:
        if in_body:
            body_lines.append(line)
            continue
        if line.strip() == "":
            in_body = True
            continue
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    # Host header menentukan URL; bila tidak ada pakai {{BaseURL}}
    host = headers.pop("Host", "").strip()
    if target.startswith("http://") or target.startswith("https://"):
        path = target
    elif host:
        scheme = "https" if headers.get("X-Forwarded-Proto") == "https" or "{{Scheme}}" in host else "http"
        host = host.replace("{{Hostname}}", "{{Hostname}}")
        path = f"{scheme}://{host}{target if target.startswith('/') else '/' + target}"
    else:
        path = "{{BaseURL}}" + (target if target.startswith("/") else "/" + target)
    req: dict[str, Any] = {"method": method, "path": [path], "headers": headers}
    body = "\n".join(body_lines).strip("\n")
    if body:
        req["body"] = body
    if default_headers:
        merged = dict(default_headers)
        merged.update(req["headers"])
        req["headers"] = merged
    return req


def from_nuclei(data: dict) -> dict:
    """Importer subset template gaya Nuclei (HTTP requests, matchers, extractors).

    Mendukung kunci ``http`` (Nuclei v3) maupun ``requests``, serta ``raw`` request
    sederhana. Fitur di luar subset diabaikan dengan aman.
    """
    if not isinstance(data, dict):
        raise TemplateError("template harus berupa mapping")
    src = copy.deepcopy(data)
    out: dict[str, Any] = {}
    out["id"] = src.get("id")
    info_in = src.get("info") or {}
    if not isinstance(info_in, dict):
        info_in = {}
    classif = info_in.get("classification") if isinstance(info_in.get("classification"), dict) else {}
    tags = info_in.get("tags")
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    info_out: dict[str, Any] = {
        "name": info_in.get("name"),
        "author": _as_list(info_in.get("author")),
        "severity": info_in.get("severity") or "info",
        "tags": tags or [],
        "description": info_in.get("description") or "",
        "reference": _as_list(info_in.get("reference")),
        "remediation": info_in.get("remediation") or "",
        "intrusive": bool(info_in.get("intrusive") or False),
    }
    cwe = classif.get("cwe-id") or info_in.get("cwe")
    if isinstance(cwe, list):
        cwe = cwe[0] if cwe else ""
    if cwe:
        info_out["cwe"] = str(cwe)
    cvss = classif.get("cvss-score") if classif.get("cvss-score") is not None else info_in.get("cvss")
    if cvss is not None:
        try:
            info_out["cvss"] = float(cvss)
        except (TypeError, ValueError):
            pass
    out["info"] = info_out

    raw_requests = src.get("http") if src.get("http") is not None else src.get("requests")
    if not isinstance(raw_requests, list):
        raw_requests = _as_list(raw_requests) if raw_requests else []
    requests: list[dict] = []
    for req in raw_requests:
        if not isinstance(req, dict):
            continue
        if req.get("raw"):
            raw_blocks = req["raw"] if isinstance(req["raw"], list) else [req["raw"]]
            for raw_block in raw_blocks:
                embedded = _convert_raw_request(str(raw_block))
                if not embedded:
                    continue
                for key in ("matchers", "extractors", "matchers-condition", "stop-at-first-match", "redirects", "cookie-reuse"):
                    if key in req:
                        embedded[key] = req[key]
                requests.append(embedded)
            continue
        r: dict[str, Any] = {
            "method": str(req.get("method") or "GET").upper(),
            "path": _as_list(req.get("path")),
            "headers": req.get("headers") or {},
        }
        for key in ("body", "redirects", "cookie-reuse", "stop-at-first-match", "matchers-condition", "attack"):
            if key in req:
                r[key] = req[key]
        if "payloads" in req and isinstance(req["payloads"], dict):
            r["payloads"] = {k: _as_list(v) for k, v in req["payloads"].items()}
        if "matchers" in req:
            r["matchers"] = req["matchers"]
        if "extractors" in req:
            kept = []
            for ex in req["extractors"] or []:
                if isinstance(ex, dict) and str(ex.get("type", "")).lower() in ("regex", "json", "kval"):
                    kept.append(ex)
            if kept:
                r["extractors"] = kept
        requests.append(r)
    out["requests"] = requests
    if "stop-at-first-match" in src:
        out["stop-at-first-match"] = bool(src["stop-at-first-match"])
    return out


def parse_template_text(text: str) -> dict:
    """Parse YAML lalu konversi (bila perlu) dan normalisasi."""
    data = load_yaml(text)
    if not isinstance(data, dict):
        raise TemplateError("template harus berupa mapping YAML")
    # deteksi gaya nuclei: ada 'http' atau author string/tags string
    info = data.get("info") or {}
    nuclei_style = "http" in data or (isinstance(info, dict) and isinstance(info.get("author"), str)) or any(
        isinstance(r, dict) and "raw" in r for r in (data.get("http") or data.get("requests") or []) if isinstance(r, dict)
    )
    if nuclei_style:
        data = from_nuclei(data)
    return normalize_template(data)
