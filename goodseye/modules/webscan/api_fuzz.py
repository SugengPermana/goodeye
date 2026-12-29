"""API fuzzing: OpenAPI/Swagger parser, Postman v2.1 & HAR import, endpoint probing,
hidden parameter discovery, content-type switching, JSON body mutation (opt-in), IDOR/BOLA compare."""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
from typing import Any, Callable
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import yaml

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from .crawler import normalize_url

SPEC_GUESS_PATHS = [
    "/openapi.json", "/swagger.json", "/api/openapi.json", "/api-docs", "/v2/api-docs", "/v3/api-docs",
    "/swagger/v1/swagger.json", "/api/swagger.json", "/docs/openapi.json", "/api/v1/openapi.json",
]
HIDDEN_PARAM_WORDS = [
    "debug", "test", "admin", "internal", "hidden", "secret", "token", "key", "api_key", "apikey",
    "format", "callback", "redirect", "next", "url", "uri", "file", "path", "page", "id", "user_id",
    "role", "is_admin", "include", "fields", "filter", "sort", "limit", "offset", "source", "trace",
    "preview", "raw", "download", "access", "auth", "sig", "signature", "ref", "template", "lang",
]
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
CONTENT_TYPES = ["application/json", "text/html", "application/xml", "text/plain", "*/*"]


# --------------------------------------------------------------------------
# Schema helpers
# --------------------------------------------------------------------------
def _ref_name(ref: str) -> str:
    return str(ref or "").rsplit("/", 1)[-1]


def resolve_ref(spec: dict[str, Any], node: Any, _depth: int = 0) -> Any:
    if _depth > 12 or not isinstance(node, dict):
        return node
    ref = node.get("$ref")
    if not ref or not isinstance(ref, str):
        return node
    if not ref.startswith("#/"):
        return node
    cur: Any = spec
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return node
    merged = dict(cur) if isinstance(cur, dict) else {}
    for k, v in node.items():
        if k != "$ref":
            merged[k] = v
    return resolve_ref(spec, merged, _depth + 1)


def sample_from_schema(spec: dict[str, Any], schema: Any, _depth: int = 0) -> Any:
    """Buat contoh JSON body yang aman dari schema OpenAPI/Swagger."""
    if _depth > 8:
        return None
    schema = resolve_ref(spec, schema, _depth)
    if not isinstance(schema, dict):
        return None
    if "example" in schema:
        return schema["example"]
    if "default" in schema:
        return schema["default"]
    if isinstance(schema.get("examples"), list) and schema["examples"]:
        ex = schema["examples"][0]
        return ex.get("value") if isinstance(ex, dict) else ex
    if schema.get("enum"):
        return schema["enum"][0]
    if schema.get("allOf"):
        out: dict[str, Any] = {}
        for sub in schema["allOf"]:
            val = sample_from_schema(spec, sub, _depth + 1)
            if isinstance(val, dict):
                out.update(val)
        return out
    if schema.get("oneOf") or schema.get("anyOf"):
        opts = schema.get("oneOf") or schema.get("anyOf")
        return sample_from_schema(spec, opts[0], _depth + 1)
    stype = schema.get("type")
    if isinstance(stype, list):
        stype = next((t for t in stype if t != "null"), "string")
    if not stype:
        if "properties" in schema:
            stype = "object"
        elif "items" in schema:
            stype = "array"
        else:
            return "string"
    if stype == "object":
        out = {}
        props = schema.get("properties") or {}
        required = set(schema.get("required") or [])
        for name, sub in props.items():
            if required and name not in required and len(out) >= 6:
                continue
            out[name] = sample_from_schema(spec, sub, _depth + 1)
        return out
    if stype == "array":
        item = sample_from_schema(spec, schema.get("items") or {"type": "string"}, _depth + 1)
        return [item] if item is not None else []
    if stype == "integer":
        return 1
    if stype == "number":
        return 1.0
    if stype == "boolean":
        return True
    if stype == "null":
        return None
    fmt = schema.get("format") or ""
    if fmt == "date":
        return "2024-01-01"
    if fmt == "date-time":
        return "2024-01-01T00:00:00Z"
    if fmt == "email":
        return "user@example.com"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000000"
    if fmt == "uri":
        return "https://example.com/"
    return "string" if not schema.get("minLength") else "a" * min(int(schema["minLength"]), 32)


def _sample_param(param: dict[str, Any]) -> str:
    if "example" in param:
        return str(param["example"])
    if "default" in param and param["default"] is not None:
        return str(param["default"])
    schema = param.get("schema") or {}
    if isinstance(schema, dict):
        if schema.get("enum"):
            return str(schema["enum"][0])
        if schema.get("example") is not None:
            return str(schema["example"])
        if schema.get("default") is not None:
            return str(schema["default"])
    if param.get("enum"):
        return str(param["enum"][0])
    stype = (schema.get("type") if isinstance(schema, dict) else None) or param.get("type") or "string"
    if stype in ("integer", "number"):
        return "1"
    if stype == "boolean":
        return "true"
    fmt = (schema.get("format") if isinstance(schema, dict) else None) or param.get("format") or ""
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000000"
    if fmt == "date":
        return "2024-01-01"
    return "1" if param.get("name", "").lower().endswith("id") else "test"


def _substitute_path(path: str, params: list[dict[str, Any]]) -> str:
    def repl(m: re.Match) -> str:
        name = m.group(1)
        for p in params:
            if p.get("name") == name and p.get("in") == "path":
                return _sample_param(p)
        low = name.lower()
        if low.endswith("id"):
            return "1"
        return "test"

    return re.sub(r"\{([^}]+)\}", repl, path)


def _origin(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


# --------------------------------------------------------------------------
# OpenAPI / Swagger
# --------------------------------------------------------------------------
def parse_openapi(spec: dict[str, Any], base_url: str | None = None) -> dict[str, Any]:
    """Parse OpenAPI 3.x atau Swagger 2.0 → daftar endpoint + parameter + security scheme."""
    if not isinstance(spec, dict):
        raise ValueError("spesifikasi OpenAPI harus berupa objek")
    version = spec.get("openapi") or ""
    swagger = spec.get("swagger") or ""
    if not version and not swagger:
        raise ValueError("dokumen bukan OpenAPI/Swagger (tidak ada field 'openapi'/'swagger')")
    info = spec.get("info") or {}
    result: dict[str, Any] = {
        "spec_version": version or swagger,
        "title": info.get("title") or "",
        "version": info.get("version") or "",
        "description": (info.get("description") or "")[:500],
        "servers": [],
        "security_schemes": {},
        "security": spec.get("security") or [],
        "endpoints": [],
    }
    api_base = ""
    if version:
        for s in spec.get("servers") or []:
            if isinstance(s, dict) and s.get("url"):
                url = str(s["url"])
                # ganti variabel server {var} dengan default
                for k, v in (s.get("variables") or {}).items():
                    if isinstance(v, dict):
                        url = url.replace("{" + k + "}", str(v.get("default") or ""))
                result["servers"].append(url)
        comp = spec.get("components") or {}
        for name, scheme in (comp.get("securitySchemes") or {}).items():
            scheme = resolve_ref(spec, scheme)
            if isinstance(scheme, dict):
                result["security_schemes"][name] = {
                    "type": scheme.get("type"), "scheme": scheme.get("scheme"),
                    "in": scheme.get("in"), "name": scheme.get("name"),
                    "bearerFormat": scheme.get("bearerFormat"),
                    "flows": list((scheme.get("flows") or {}).keys()) if isinstance(scheme.get("flows"), dict) else [],
                }
        if result["servers"]:
            server = result["servers"][0]
            if server.startswith("/") and base_url:
                api_base = _origin(base_url) + server
            elif server.startswith(("http://", "https://")):
                api_base = server.rstrip("/")
            elif base_url:
                api_base = base_url.rstrip("/")
        else:
            api_base = (base_url or "").rstrip("/")
    else:
        host = spec.get("host") or ""
        base_path = spec.get("basePath") or ""
        schemes = spec.get("schemes") or (["https"] if host else [])
        if host:
            api_base = f"{schemes[0]}://{host}{base_path}"
            result["servers"].append(api_base)
        else:
            api_base = ((_origin(base_url) if base_url else "") + base_path).rstrip("/")
            if api_base:
                result["servers"].append(api_base)
        for name, scheme in (spec.get("securityDefinitions") or {}).items():
            if isinstance(scheme, dict):
                result["security_schemes"][name] = {
                    "type": scheme.get("type"), "scheme": scheme.get("scheme"),
                    "in": scheme.get("in"), "name": scheme.get("name"),
                    "flow": scheme.get("flow"), "tokenUrl": scheme.get("tokenUrl"),
                }
    if api_base and base_url:
        try:
            if api_base == api_base.rstrip("/") and not api_base.startswith("http"):
                api_base = base_url.rstrip("/")
        except Exception:
            pass
    result["base_url"] = api_base or (base_url or "")

    global_security = result["security"]
    for raw_path, path_item in (spec.get("paths") or {}).items():
        path_item = resolve_ref(spec, path_item)
        if not isinstance(path_item, dict):
            continue
        path_params = [p for p in (path_item.get("parameters") or []) if isinstance(p, dict)]
        for method, op in path_item.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head", "trace"):
                continue
            if not isinstance(op, dict):
                continue
            params: list[dict[str, Any]] = []
            seen: set[tuple[str, str]] = set()
            merged_params = list(path_params) + [p for p in (op.get("parameters") or []) if isinstance(p, dict)]
            for p in merged_params:
                p = resolve_ref(spec, p)
                if not isinstance(p, dict) or not p.get("name"):
                    continue
                key = (str(p.get("name")), str(p.get("in")))
                if key in seen:
                    continue
                seen.add(key)
                schema = resolve_ref(spec, p.get("schema") or {})
                if not isinstance(schema, dict):
                    schema = {}
                params.append({
                    "name": p.get("name"), "in": p.get("in") or "query", "required": bool(p.get("required")),
                    "type": schema.get("type") or p.get("type") or "string",
                    "format": schema.get("format") or p.get("format") or "",
                    "description": (p.get("description") or "")[:200],
                    "example": _sample_param({**p, "schema": schema}),
                    "enum": schema.get("enum") or p.get("enum") or [],
                })
            body_sample = None
            body_schema: dict[str, Any] | None = None
            body_content_types: list[str] = []
            if version:
                rb = resolve_ref(spec, op.get("requestBody") or {})
                if isinstance(rb, dict):
                    content = rb.get("content") or {}
                    if isinstance(content, dict):
                        body_content_types = list(content.keys())
                        ct = content.get("application/json") or next((v for k, v in content.items() if "json" in k), None) or (next(iter(content.values())) if content else None)
                        if isinstance(ct, dict):
                            body_schema = ct.get("schema")
                            body_sample = sample_from_schema(spec, body_schema)
            else:
                for p in merged_params:
                    p = resolve_ref(spec, p)
                    if isinstance(p, dict) and p.get("in") == "body":
                        body_schema = p.get("schema") or {}
                        body_sample = sample_from_schema(spec, body_schema)
                        body_content_types = op.get("consumes") or spec.get("consumes") or ["application/json"]
                        break
            effective_base = api_base or (base_url or "")
            full_path = (effective_base.rstrip("/") + "/" + str(raw_path).lstrip("/")) if effective_base else str(raw_path)
            concrete = _substitute_path(full_path, params)
            security = op.get("security") if "security" in op else global_security
            result["endpoints"].append({
                "method": method.upper(),
                "path": str(raw_path),
                "url": concrete,
                "url_template": full_path,
                "operation_id": op.get("operationId") or "",
                "summary": (op.get("summary") or "")[:200],
                "description": (op.get("description") or "")[:300],
                "tags": op.get("tags") or [],
                "parameters": params,
                "body_sample": body_sample,
                "body_content_types": body_content_types,
                "security": security or [],
                "auth_required": bool(security),
                "deprecated": bool(op.get("deprecated")),
            })
    return result


def spec_matches_openapi(data: Any) -> bool:
    return isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict)


async def fetch_spec(client: HttpClient, url: str, *, allow_out_of_scope: bool = False) -> dict[str, Any]:
    """Ambil & parse spesifikasi OpenAPI dari URL (JSON/YAML). Raise ValueError bila bukan spec."""
    try:
        resp = await client.get(url, follow_redirects=True, allow_out_of_scope=allow_out_of_scope, headers={"Accept": "application/json, application/yaml, text/yaml, */*"})
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        raise ValueError(f"gagal mengambil spec: {exc}") from exc
    if resp.status_code >= 400:
        raise ValueError(f"HTTP {resp.status_code} saat mengambil spec")
    text = resp.text or ""
    if len(text) > 5_000_000:
        raise ValueError("spec terlalu besar (>5 MB)")
    data: Any = None
    try:
        data = json.loads(text)
    except ValueError:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"spec bukan JSON/YAML valid: {str(exc)[:120]}") from exc
    if not spec_matches_openapi(data):
        raise ValueError("dokumen bukan spesifikasi OpenAPI/Swagger")
    return data


# --------------------------------------------------------------------------
# Postman v2.1 & HAR import
# --------------------------------------------------------------------------
def _postman_url(url: Any) -> str:
    if isinstance(url, str):
        return url
    if isinstance(url, dict):
        if url.get("raw"):
            return str(url["raw"])
        host = url.get("host") or []
        path = url.get("path") or []
        host_s = ".".join(host) if isinstance(host, list) else str(host)
        path_s = "/".join(str(p) for p in path) if isinstance(path, list) else str(path)
        return f"{host_s}/{path_s}"
    return ""


def _postman_body(body: Any) -> dict[str, Any]:
    if not isinstance(body, dict) or body.get("disabled"):
        return {}
    mode = body.get("mode")
    if mode == "raw":
        raw = body.get("raw") or ""
        sample: Any = None
        try:
            sample = json.loads(raw)
        except ValueError:
            sample = raw if raw else None
        return {"sample": sample, "content_type": "application/json" if isinstance(sample, (dict, list)) else "text/plain"}
    if mode == "urlencoded":
        items = [i for i in body.get("urlencoded") or [] if isinstance(i, dict) and not i.get("disabled")]
        data = {str(i.get("key")): str(i.get("value") or "") for i in items if i.get("key")}
        return {"sample": data, "content_type": "application/x-www-form-urlencoded"}
    if mode == "formdata":
        items = [i for i in body.get("formdata") or [] if isinstance(i, dict) and not i.get("disabled")]
        data = {str(i.get("key")): str(i.get("value") or "") for i in items if i.get("key") and i.get("type") != "file"}
        return {"sample": data, "content_type": "multipart/form-data"}
    if mode == "graphql":
        g = body.get("graphql") or {}
        return {"sample": {"query": g.get("query") or ""}, "content_type": "application/json", "graphql": True}
    return {}


def import_postman(collection: dict[str, Any], base_url: str | None = None) -> list[dict[str, Any]]:
    """Import Postman Collection v2.x → daftar endpoint {method,url,headers,body_sample,content_type,name}."""
    variables: dict[str, str] = {}
    if isinstance(collection, dict):
        for v in collection.get("variable") or []:
            if isinstance(v, dict) and v.get("key"):
                variables[str(v["key"])] = str(v.get("value") or "")
    out: list[dict[str, Any]] = []

    def subst(text: str) -> str:
        def repl(m: re.Match) -> str:
            key = m.group(1)
            return variables.get(key, m.group(0))
        return re.sub(r"\{\{([^}]+)\}\}", repl, text or "")

    def walk(items: Any) -> None:
        for item in items or []:
            if not isinstance(item, dict):
                continue
            if isinstance(item.get("item"), list):
                walk(item["item"])
                continue
            req = item.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method") or "GET").upper()
            raw_url = subst(_postman_url(req.get("url")))
            if not raw_url:
                continue
            if "://" not in raw_url and base_url:
                raw_url = urljoin(base_url.rstrip("/") + "/", raw_url.lstrip("/"))
            headers: dict[str, str] = {}
            for h in req.get("header") or []:
                if isinstance(h, dict) and h.get("key") and not h.get("disabled"):
                    if str(h["key"]).lower() in ("host", "content-length"):
                        continue
                    headers[str(h["key"])] = subst(str(h.get("value") or ""))
            body = _postman_body(req.get("body"))
            parsed = urlparse(raw_url)
            out.append({
                "method": method,
                "url": raw_url,
                "url_template": raw_url.split("?")[0],
                "path": parsed.path or "/",
                "name": item.get("name") or "",
                "headers": headers,
                "body_sample": body.get("sample"),
                "body_content_types": [body["content_type"]] if body.get("content_type") else [],
                "content_type": body.get("content_type"),
                "parameters": [{"name": k, "in": "query", "required": False, "type": "string", "example": v} for k, v in parse_qsl(parsed.query, keep_blank_values=True)],
                "auth_required": bool(req.get("auth")),
                "source": "postman",
            })

    walk(collection.get("item") if isinstance(collection, dict) else [])
    return out


def import_har(har: dict[str, Any], base_url: str | None = None) -> list[dict[str, Any]]:
    """Import HAR → daftar endpoint unik (method + path)."""
    log = (har or {}).get("log") if isinstance(har, dict) else None
    entries = (log or {}).get("entries") or []
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for e in entries:
        if not isinstance(e, dict):
            continue
        req = e.get("request") or {}
        if not isinstance(req, dict) or not req.get("url"):
            continue
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url"))
        parsed = urlparse(url)
        key = (method, parsed.path + ("?" + parsed.query if parsed.query else ""))
        if key in seen:
            continue
        seen.add(key)
        headers = {}
        for h in req.get("headers") or []:
            if isinstance(h, dict) and h.get("name") and str(h["name"]).lower() not in ("host", "content-length", "cookie", "authorization"):
                headers[str(h["name"])] = str(h.get("value") or "")
        body = req.get("postData") or {}
        sample: Any = body.get("text") if isinstance(body, dict) else None
        if isinstance(sample, str) and (body.get("mimeType") or "").find("json") >= 0:
            try:
                sample = json.loads(sample)
            except ValueError:
                pass
        qparams = [{"name": k, "in": "query", "required": False, "type": "string", "example": v} for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
        resp = e.get("response") or {}
        out.append({
            "method": method, "url": url, "url_template": url.split("?")[0], "path": parsed.path or "/",
            "name": "", "headers": headers, "body_sample": sample,
            "body_content_types": [body.get("mimeType")] if isinstance(body, dict) and body.get("mimeType") else [],
            "parameters": qparams, "auth_required": False, "source": "har",
            "observed_status": resp.get("status") if isinstance(resp, dict) else None,
        })
        if len(out) >= 500:
            break
    return out


def parse_import(data: Any, base_url: str | None = None) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    """Auto-detect OpenAPI / Postman / HAR. Return (kind, endpoints, meta)."""
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except ValueError:
            try:
                data = yaml.safe_load(data)
            except yaml.YAMLError as exc:
                raise ValueError(f"input bukan JSON/YAML valid: {str(exc)[:120]}") from exc
    if spec_matches_openapi(data):
        parsed = parse_openapi(data, base_url)
        return "openapi", parsed["endpoints"], parsed
    if isinstance(data, dict) and isinstance(data.get("log"), dict) and isinstance(data["log"].get("entries"), list):
        return "har", import_har(data, base_url), {"title": "HAR import", "version": "", "servers": [], "security_schemes": {}, "endpoints": []}
    if isinstance(data, dict) and isinstance(data.get("item"), list) and isinstance(data.get("info"), dict) and ("_postman_id" in data["info"] or "schema" in data["info"] or "name" in data["info"]):
        eps = import_postman(data, base_url)
        return "postman", eps, {"title": data["info"].get("name") or "Postman", "version": "", "servers": [], "security_schemes": {}, "endpoints": eps}
    raise ValueError("format tidak dikenali (bukan OpenAPI/Swagger, Postman v2.1, atau HAR)")


# --------------------------------------------------------------------------
# Probing
# --------------------------------------------------------------------------
def _resp_fingerprint(resp) -> dict[str, Any]:
    content = resp.content or b""
    return {"status": resp.status_code, "length": len(content), "hash": hashlib.sha256(content[:200_000]).hexdigest()[:16], "content_type": (resp.headers.get("content-type") or "").split(";")[0].strip().lower()}


async def probe_endpoints(
    client: HttpClient,
    endpoints: list[dict[str, Any]],
    *,
    max_endpoints: int = 80,
    concurrency: int = 5,
    log: Callable[[str], None] | None = None,
) -> list[dict[str, Any]]:
    """Probe non-destruktif: GET hanya untuk GET/HEAD; endpoint lain hanya OPTIONS (cek Allow)."""
    sem = asyncio.Semaphore(max(1, concurrency))
    results: list[dict[str, Any]] = []
    budget_hit = False

    async def one(ep: dict[str, Any]) -> None:
        nonlocal budget_hit
        method = str(ep.get("method") or "GET").upper()
        url = ep.get("url") or ""
        headers = dict(ep.get("headers") or {})
        entry = {"method": method, "url": url, "probe": "", "status": 0, "length": 0, "content_type": "", "allowed": "", "note": ""}
        async with sem:
            if budget_hit:
                return
            try:
                if method in ("GET", "HEAD"):
                    entry["probe"] = method
                    resp = await client.request(method, url, headers=headers, follow_redirects=False)
                else:
                    entry["probe"] = "OPTIONS"
                    resp = await client.request("OPTIONS", url, headers=headers, follow_redirects=False)
            except RequestBudgetExceeded:
                budget_hit = True
                return
            except Exception as exc:
                entry["note"] = str(exc)[:160]
                results.append(entry)
                return
        fp = _resp_fingerprint(resp)
        entry.update({"status": fp["status"], "length": fp["length"], "content_type": fp["content_type"], "allowed": resp.headers.get("allow") or ""})
        results.append(entry)

    selected = endpoints[:max_endpoints]
    await asyncio.gather(*(one(ep) for ep in selected))
    order = {"GET": 0, "HEAD": 1, "OPTIONS": 2}
    results.sort(key=lambda r: (order.get(r["method"], 9), r["url"]))
    if log:
        ok = sum(1 for r in results if 200 <= r.get("status", 0) < 300)
        log(f"  API probe: {len(results)} endpoint diuji non-destruktif (GET/OPTIONS), {ok} merespons 2xx, {sum(1 for r in results if r.get('status') == 401 or r.get('status') == 403)} butuh auth")
    return results


def _with_param(url: str, name: str, value: str) -> str:
    p = urlparse(url)
    q = parse_qsl(p.query, keep_blank_values=True)
    q.append((name, value))
    return urlunparse((p.scheme, p.netloc, p.path, "", urlencode(q), p.fragment))


async def discover_hidden_params(
    client: HttpClient,
    urls: list[str],
    *,
    params: list[str] | None = None,
    max_urls: int = 6,
    max_params: int = 28,
    concurrency: int = 5,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Bandingkan respons baseline URL vs penambahan parameter umum. Hanya GET (read-only)."""
    words = (params or HIDDEN_PARAM_WORDS)[:max_params]
    sem = asyncio.Semaphore(max(1, concurrency))
    hits: list[dict[str, Any]] = []
    tested = 0
    budget_hit = False

    async def get(url: str):
        async with sem:
            try:
                return await client.get(url, follow_redirects=False, retry_on_block=False)
            except RequestBudgetExceeded:
                raise
            except Exception:
                return None

    for base in urls[:max_urls]:
        if budget_hit:
            break
        try:
            base_resp = await get(base)
        except RequestBudgetExceeded:
            budget_hit = True
            break
        if base_resp is None or base_resp.status_code >= 400:
            continue
        base_fp = _resp_fingerprint(base_resp)
        base_body = base_resp.text[:200_000] if base_resp.status_code < 400 else ""

        async def probe(word: str) -> None:
            nonlocal tested, budget_hit
            url = _with_param(base, word, "goodseye1")
            try:
                resp = await get(url)
            except RequestBudgetExceeded:
                budget_hit = True
                return
            if resp is None:
                return
            tested += 1
            fp = _resp_fingerprint(resp)
            if fp["status"] != base_fp["status"] and fp["status"] in (200, 201, 204, 301, 302, 401, 403, 500):
                hits.append({"url": base, "param": word, "probe_url": url, "reason": "status_changed", "base_status": base_fp["status"], "status": fp["status"], "base_length": base_fp["length"], "length": fp["length"]})
                return
            if fp["status"] >= 400:
                return
            delta = abs(fp["length"] - base_fp["length"])
            threshold = max(24, int(base_fp["length"] * 0.01))
            if fp["hash"] != base_fp["hash"] and delta > threshold:
                body = resp.text[:200_000]
                reflected = body.count("goodseye1") > base_body.count("goodseye1")
                hits.append({"url": base, "param": word, "probe_url": url, "reason": "reflected" if reflected and delta <= len(word) + 16 else "response_changed", "base_status": base_fp["status"], "status": fp["status"], "base_length": base_fp["length"], "length": fp["length"]})

        await asyncio.gather(*(probe(w) for w in words))
    if log:
        log(f"  hidden parameter discovery: {tested} request, {len(hits)} indikasi parameter tersembunyi")
    return {"tested": tested, "hits": hits}


async def content_type_fuzz(client: HttpClient, urls: list[str], *, max_urls: int = 4, log: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    """GET dengan variasi header Accept untuk melihat negosiasi konten berbeda (non-destruktif)."""
    results: list[dict[str, Any]] = []
    for url in urls[:max_urls]:
        seen: dict[str, dict[str, Any]] = {}
        for accept in CONTENT_TYPES:
            try:
                resp = await client.get(url, headers={"Accept": accept}, follow_redirects=False, retry_on_block=False)
            except RequestBudgetExceeded:
                break
            except Exception:
                continue
            ctype = (resp.headers.get("content-type") or "").split(";")[0].strip().lower()
            entry = {"accept": accept, "status": resp.status_code, "content_type": ctype, "length": len(resp.content)}
            seen[accept] = entry
            results.append({"url": url, **entry})
        ctypes = {v["content_type"] for v in seen.values() if v["content_type"]}
        if len(ctypes) > 1 and log:
            log(f"  content negotiation pada {url}: {', '.join(sorted(ctypes))}")
    return results


def mutate_json_body(sample: Any, *, add_field: str = "goodseye_probe") -> list[dict[str, Any]]:
    """Buat varian mutasi JSON: hapus field, null, tipe salah, array, tambah field tak dikenal, __proto__."""
    variants: list[dict[str, Any]] = []
    if not isinstance(sample, dict) or not sample:
        return variants
    for key in list(sample.keys())[:8]:
        v = copy.deepcopy(sample)
        v.pop(key, None)
        variants.append({"mutation": f"remove:{key}", "body": v})
        v2 = copy.deepcopy(sample)
        v2[key] = None
        variants.append({"mutation": f"null:{key}", "body": v2})
        v3 = copy.deepcopy(sample)
        v3[key] = ["goodseye"] if not isinstance(v3[key], list) else "goodseye"
        variants.append({"mutation": f"type_swap:{key}", "body": v3})
    variants.append({"mutation": "add_unknown_field", "body": {**sample, add_field: "goodseye"}})
    variants.append({"mutation": "proto_pollution", "body": {**sample, "__proto__": {"isAdmin": True}}})
    variants.append({"mutation": "wrap_array", "body": [sample]})
    return variants[:24]


async def mutate_json_probe(client: HttpClient, endpoint: dict[str, Any], *, log: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    """Uji mutasi JSON pada endpoint write. HANYA dipanggil bila allow_write=True (opt-in)."""
    method = str(endpoint.get("method") or "POST").upper()
    url = endpoint.get("url") or ""
    sample = endpoint.get("body_sample")
    if method not in ("POST", "PUT", "PATCH", "DELETE") or not isinstance(sample, (dict, list)) or not sample:
        return []
    results: list[dict[str, Any]] = []
    variants = mutate_json_body(sample) if isinstance(sample, dict) else [{"mutation": "wrap_object", "body": {"data": sample}}, {"mutation": "empty_array", "body": []}]
    for var in variants:
        try:
            resp = await client.request(method, url, json=var["body"], headers={"Content-Type": "application/json"}, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            break
        except Exception as exc:
            results.append({"mutation": var["mutation"], "status": 0, "error": str(exc)[:120]})
            continue
        body = (resp.text or "")[:4000]
        server_error = resp.status_code >= 500 or any(x in body for x in ("Traceback", "stack trace", "SQLSTATE", "SyntaxError", "Unhandled", "at Object.", "goroutine ", "panic:"))
        results.append({"mutation": var["mutation"], "status": resp.status_code, "length": len(resp.content), "server_error": server_error, "excerpt": body[:300] if server_error else ""})
        if log and server_error:
            log(f"  mutasi JSON '{var['mutation']}' memicu {resp.status_code} pada {url}")
    return results


async def compare_roles(client_a: HttpClient, client_b: HttpClient, urls: list[str], *, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Bandingkan akses user A vs user B pada URL yang sama (deteksi IDOR/BOLA kasar)."""
    results: list[dict[str, Any]] = []
    findings: list[Finding] = []
    for url in urls:
        try:
            ra = await client_a.get(url, follow_redirects=False, retry_on_block=False)
            rb = await client_b.get(url, follow_redirects=False, retry_on_block=False)
        except RequestBudgetExceeded:
            break
        except Exception as exc:
            results.append({"url": url, "error": str(exc)[:160]})
            continue
        fa, fb = _resp_fingerprint(ra), _resp_fingerprint(rb)
        denied = (401, 403, 404)
        # user A ditolak, user B mendapat akses → BISA jadi B boleh, atau A kurang hak; bukan IDOR.
        # IDOR ditandai bila keduanya 200 namun konten berbeda (resource milik user berbeda).
        different = fa["status"] != fb["status"] or fa["hash"] != fb["hash"] or fa["length"] != fb["length"]
        potential = fa["status"] == 200 and fb["status"] == 200 and fa["hash"] != fb["hash"] and abs(fa["length"] - fb["length"]) > 16
        entry = {"url": url, "a": fa, "b": fb, "different": different, "potential_bola": potential}
        results.append(entry)
        if potential:
            findings.append(Finding(
                target=url, module="webscan/api/idor",
                name="Kemungkinan IDOR/BOLA: dua role melihat resource berbeda pada URL sama",
                severity="medium", confidence="low",
                evidence=(
                    f"URL: {url}\nRole A: HTTP {fa['status']}, length {fa['length']}, hash {fa['hash']}\n"
                    f"Role B: HTTP {fb['status']}, length {fb['length']}, hash {fb['hash']}\n"
                    "Kedua role mendapat 200 dengan konten berbeda — verifikasi manual apakah resource lintas-pengguna."
                ),
                remediation="Terapkan otorisasi object-level (cek kepemilikan resource di server) dan gunakan ID acak/non-enumerable.",
                cwe="CWE-639", cvss=6.5, meta={"url": url, "a": fa, "b": fb},
            ))
        if log:
            log(f"  IDOR compare {url}: A={fa['status']}/{fa['length']} B={fb['status']}/{fb['length']} potential_bola={potential}")
    return {"tested": len(results), "results": results, "findings": findings}


# --------------------------------------------------------------------------
# Orchestrator
# --------------------------------------------------------------------------
async def run_api_fuzz(
    client: HttpClient,
    base_url: str,
    *,
    spec_url: str | None = None,
    spec: dict[str, Any] | None = None,
    import_data: Any = None,
    endpoints: list[dict[str, Any]] | None = None,
    hidden_params: bool = True,
    content_types: bool = True,
    allow_write: bool = False,
    max_endpoints: int = 80,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    base = normalize_url(base_url if "://" in base_url else "https://" + base_url)
    if not base:
        raise ValueError(f"URL tidak valid: {base_url}")
    report: dict[str, Any] = {
        "base": base, "source": "", "spec": None, "discovered_spec_url": "",
        "endpoints": [], "probes": [], "hidden_params": None, "content_types": [],
        "json_mutations": [], "assets": [], "findings_meta": [],
    }
    spec_meta: dict[str, Any] = {}
    eps: list[dict[str, Any]] = []
    if endpoints:
        eps = [dict(e) for e in endpoints]
        report["source"] = "explicit"
    elif import_data is not None:
        kind, eps, spec_meta = parse_import(import_data, base)
        report["source"] = f"import:{kind}"
        report["spec"] = {k: v for k, v in spec_meta.items() if k != "endpoints"} if spec_meta else None
    elif spec is not None:
        parsed = parse_openapi(spec, base)
        eps = parsed.pop("endpoints")
        report["source"] = "openapi"
        report["spec"] = parsed
    elif spec_url:
        data = await fetch_spec(client, spec_url, allow_out_of_scope=urlparse(spec_url).hostname != urlparse(base).hostname)
        parsed = parse_openapi(data, base)
        eps = parsed.pop("endpoints")
        report["source"] = "openapi"
        report["discovered_spec_url"] = spec_url
        report["spec"] = parsed
    else:
        # coba path spesifikasi umum
        for path in SPEC_GUESS_PATHS:
            url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
            try:
                resp = await client.get(url, follow_redirects=True, retry_on_block=False, headers={"Accept": "application/json, application/yaml, */*"})
            except RequestBudgetExceeded:
                break
            except Exception:
                continue
            if resp.status_code != 200:
                continue
            text = resp.text or ""
            if not text.lstrip().startswith("{") and "openapi" not in text[:2000].lower() and "swagger" not in text[:2000].lower():
                continue
            try:
                data = json.loads(text)
            except ValueError:
                try:
                    data = yaml.safe_load(text)
                except yaml.YAMLError:
                    continue
            if spec_matches_openapi(data):
                parsed = parse_openapi(data, base)
                eps = parsed.pop("endpoints")
                report["source"] = "openapi"
                report["discovered_spec_url"] = str(resp.url)
                report["spec"] = parsed
                if log:
                    log(f"  spesifikasi OpenAPI publik ditemukan: {url} ({len(eps)} endpoint)")
                break
        if report["source"] != "openapi":
            report["source"] = "none"
            if log:
                log("  tidak ada spesifikasi API ditemukan; hanya menguji halaman utama")

    # dedupe & batasi endpoint
    unique_eps: list[dict[str, Any]] = []
    seen_eps: set[tuple[str, str]] = set()
    for e in eps:
        key = (str(e.get("method") or "GET").upper(), str(e.get("url") or ""))
        if not key[1] or key in seen_eps:
            continue
        seen_eps.add(key)
        entry = dict(e)
        entry["method"] = key[0]
        if "headers" not in entry or not isinstance(entry.get("headers"), dict):
            entry["headers"] = {}
        unique_eps.append(entry)
    unique_eps = unique_eps[:max_endpoints]
    report["endpoints"] = [
        {k: e.get(k) for k in ("method", "url", "path", "operation_id", "summary", "tags", "parameters", "body_sample", "security", "auth_required", "source")}
        for e in unique_eps
    ]
    if not unique_eps:
        unique_eps = [{"method": "GET", "url": base, "path": urlparse(base).path or "/", "headers": {}, "parameters": [], "name": "base"}]
    report["probes"] = await probe_endpoints(client, unique_eps, max_endpoints=max_endpoints, log=log)

    # aset endpoint
    ep_assets: dict[str, list[str]] = {}
    for e in unique_eps:
        ep_assets.setdefault(e["url"], [])
        if e["method"] not in ep_assets[e["url"]]:
            ep_assets[e["url"]].append(e["method"])
    for url, methods in ep_assets.items():
        report["assets"].append({"kind": "endpoint", "value": url, "meta": {"methods": ",".join(sorted(methods)), "source": report["source"]}})
    for pr in report["probes"]:
        if pr.get("status") == 200 and pr.get("probe") == "GET":
            report["assets"].append({"kind": "http", "value": pr["url"], "meta": {"status": pr["status"], "length": pr["length"], "content_type": pr.get("content_type", ""), "source": "api-probe"}})

    get_urls = list(dict.fromkeys(pr["url"] for pr in report["probes"] if pr.get("probe") == "GET" and 200 <= pr.get("status", 0) < 400))[:8]
    if hidden_params and get_urls:
        report["hidden_params"] = await discover_hidden_params(client, get_urls, log=log)
    if content_types and get_urls:
        report["content_types"] = await content_type_fuzz(client, get_urls, log=log)

    # JSON body mutation hanya dengan izin eksplisit
    if allow_write:
        for e in unique_eps:
            if str(e.get("method")).upper() in ("POST", "PUT", "PATCH") and isinstance(e.get("body_sample"), (dict, list)) and e.get("body_sample"):
                muts = await mutate_json_probe(client, e, log=log)
                for m in muts:
                    report["json_mutations"].append({"url": e["url"], "method": e["method"], **m})
                if len(report["json_mutations"]) > 40:
                    break

    if report.get("discovered_spec_url"):
        report["findings_meta"].append({"kind": "spec_exposed", "url": report["discovered_spec_url"], "title": (report.get("spec") or {}).get("title", ""), "endpoints": len(unique_eps)})
    if report.get("hidden_params") and report["hidden_params"].get("hits"):
        report["findings_meta"].append({"kind": "hidden_params", "hits": report["hidden_params"]["hits"][:30]})
    if report.get("json_mutations"):
        errs = [m for m in report["json_mutations"] if m.get("server_error")]
        if errs:
            report["findings_meta"].append({"kind": "json_mutation_errors", "hits": errs[:20]})
    return report


def api_fuzz_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for meta in report.get("findings_meta") or []:
        kind = meta.get("kind")
        if kind == "spec_exposed":
            findings.append(Finding(
                target=target, module="webscan/api",
                name="Dokumentasi API (OpenAPI/Swagger) terekspos publik",
                severity="low", confidence="high",
                evidence=f"URL spec: {meta.get('url')}\nJudul: {meta.get('title') or '-'}\nJumlah endpoint: {meta.get('endpoints')}",
                remediation="Batasi akses dokumentasi API ke jaringan internal atau di balik autentikasi di produksi; jangan sertakan contoh kredensial.",
                cwe="CWE-200", cvss=3.7, meta={"spec_url": meta.get("url")},
            ))
        elif kind == "hidden_params":
            hits = meta.get("hits") or []
            compact = "; ".join(f"{h['param']} ({h['reason']}, {h['base_status']}→{h['status']}, len {h['base_length']}→{h['length']})" for h in hits[:12])
            findings.append(Finding(
                target=target, module="webscan/api/hidden-params",
                name="Parameter tersembunyi memengaruhi respons API",
                severity="low", confidence="medium",
                evidence=f"URL: {hits[0]['url'] if hits else target}\nIndikasi: {compact}",
                remediation="Terapkan allowlist parameter yang diterima, validasi input, dan tinjau parameter debug/internal yang tidak terdokumentasi.",
                cwe="CWE-20", cvss=3.1, meta={"hits": hits[:20]},
            ))
        elif kind == "json_mutation_errors":
            hits = meta.get("hits") or []
            compact = "; ".join(f"{h['url']} [{h['method']}] mutasi {h['mutation']} → HTTP {h['status']}" for h in hits[:10])
            findings.append(Finding(
                target=target, module="webscan/api/json-mutation",
                name="Mutasi JSON memicu error server (indikasi validasi lemah)",
                severity="medium", confidence="medium",
                evidence=compact,
                remediation="Validasi schema request secara ketat, tangani error tanpa stack trace, dan kembalikan 4xx untuk input tidak valid.",
                cwe="CWE-20", cvss=5.3, meta={"hits": hits[:15]},
            ))
    return findings
