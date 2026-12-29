"""GraphQL: deteksi endpoint, introspection, schema dump, fuzzing query/mutation ringan (non-destruktif)."""
from __future__ import annotations

import json
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.findings import Finding
from ...core.http import HttpClient, RequestBudgetExceeded
from .crawler import normalize_url

DEFAULT_PATHS = ["/graphql", "/graphiql", "/api/graphql", "/v1/graphql", "/v2/graphql", "/query", "/api/v1/graphql", "/gql"]

INTROSPECTION_QUERY = """
query GoodsEyeIntrospection {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      kind
      name
      description
      fields(includeDeprecated: true) {
        name
        description
        args { name description type { ...TypeRef } defaultValue }
        type { ...TypeRef }
      }
      inputFields { name description type { ...TypeRef } defaultValue }
      interfaces { ...TypeRef }
      enumValues(includeDeprecated: true) { name description }
      possibleTypes { ...TypeRef }
    }
    directives { name description locations args { name type { ...TypeRef } defaultValue } }
  }
}
fragment TypeRef on __Type {
  kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name ofType { kind name } } } } } }
}
""".strip()

_TYPENAME_PROBE = "{__typename}"


def _type_to_str(t: dict[str, Any] | None) -> str:
    if not isinstance(t, dict):
        return ""
    kind = t.get("kind") or ""
    if kind in ("NON_NULL", "LIST"):
        inner = _type_to_str(t.get("ofType"))
        return f"[{inner}]" if kind == "LIST" else f"{inner}!"
    return str(t.get("name") or "")


def _is_required_arg(arg: dict[str, Any]) -> bool:
    t = arg.get("type") or {}
    if t.get("kind") == "NON_NULL":
        return True
    if arg.get("defaultValue") is not None:
        return False
    return False


def _looks_like_graphql(resp) -> tuple[bool, dict[str, Any] | None]:
    ctype = (resp.headers.get("content-type") or "").lower()
    text = ""
    try:
        text = resp.text or ""
    except Exception:
        return False, None
    if "json" not in ctype and not text.lstrip().startswith(("{", "[")):
        # graphiql UI (HTML) bukan bukti JSON API; tetap tandai hanya jika ada hint graphql
        if "graphiql" in text.lower() or "graphql" in text.lower() and resp.status_code == 200:
            return True, None
        return False, None
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return False, None
    top_keys = set(data.keys()) if isinstance(data, dict) else set()
    if top_keys & {"data", "errors"}:
        blob = json.dumps(data, ensure_ascii=False).lower()
        if resp.status_code == 400 and "graphql" not in blob and "query" not in blob and "syntax" not in blob:
            return False, None
        return True, data if isinstance(data, dict) else None
    return False, None


async def _post_query(client: HttpClient, endpoint: str, query: str, *, variables: dict[str, Any] | None = None,
                      operation: str | None = None, timeout: float = 15.0):
    payload: dict[str, Any] = {"query": query}
    if variables:
        payload["variables"] = variables
    if operation:
        payload["operationName"] = operation
    return await client.post(
        endpoint,
        json=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        follow_redirects=False,
        timeout=timeout,
        retry_on_block=False,
    )


async def detect_graphql_endpoint(client: HttpClient, url: str) -> dict[str, Any]:
    """Deteksi apakah URL adalah endpoint GraphQL. Coba POST {__typename} lalu GET."""
    result: dict[str, Any] = {"url": url, "is_graphql": False, "status": 0, "note": ""}
    try:
        resp = await _post_query(client, url, _TYPENAME_PROBE)
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        result["note"] = f"request gagal: {str(exc)[:160]}"
        resp = None
    if resp is not None:
        result["status"] = resp.status_code
        ok, data = _looks_like_graphql(resp)
        if ok:
            result["is_graphql"] = True
            result["mode"] = "POST"
            if data and isinstance(data.get("data"), dict) and data["data"].get("__typename"):
                result["typename"] = str(data["data"]["__typename"])
            return result
        if resp.status_code in (405, 415, 400) or not ok:
            # coba GET ?query=
            try:
                gresp = await client.get(url, params={"query": _TYPENAME_PROBE}, headers={"Accept": "application/json"}, follow_redirects=False, retry_on_block=False)
            except RequestBudgetExceeded:
                raise
            except Exception:
                gresp = None
            if gresp is not None:
                ok2, data2 = _looks_like_graphql(gresp)
                if ok2 and data2 is not None:
                    result.update({"is_graphql": True, "status": gresp.status_code, "mode": "GET"})
                    if isinstance(data2.get("data"), dict) and data2["data"].get("__typename"):
                        result["typename"] = str(data2["data"]["__typename"])
                    return result
    elif resp is None:
        # koneksi gagal, tak perlu GET
        return result
    return result


async def introspect(client: HttpClient, endpoint: str, *, timeout: float = 20.0) -> dict[str, Any]:
    """Jalankan introspection query standar. Return {enabled, query_type, mutation_type, queries, mutations, types, raw, errors}."""
    try:
        resp = await _post_query(client, endpoint, INTROSPECTION_QUERY, operation="GoodsEyeIntrospection", timeout=timeout)
    except RequestBudgetExceeded:
        raise
    except Exception as exc:
        return {"enabled": False, "error": str(exc)[:200], "queries": [], "mutations": [], "types": [], "raw": None}
    base: dict[str, Any] = {"enabled": False, "status": resp.status_code, "queries": [], "mutations": [], "types": [], "raw": None, "errors": []}
    try:
        data = resp.json()
    except ValueError:
        base["note"] = "respons bukan JSON (introspection diblokir/dinonaktifkan?)"
        return base
    if not isinstance(data, dict):
        return base
    if data.get("errors"):
        base["errors"] = [str(e.get("message") if isinstance(e, dict) else e)[:300] for e in (data.get("errors") or [])[:10]]
    schema = ((data.get("data") or {}).get("__schema")) if isinstance(data.get("data"), dict) else None
    if not isinstance(schema, dict):
        base["note"] = "introspection tidak mengembalikan __schema (kemungkinan dinonaktifkan)"
        return base
    types_raw = schema.get("types") or []
    types: list[dict[str, Any]] = []
    queries: list[dict[str, Any]] = []
    mutations: list[dict[str, Any]] = []
    query_name = (schema.get("queryType") or {}).get("name")
    mutation_name = (schema.get("mutationType") or {}).get("name")
    subscription_name = (schema.get("subscriptionType") or {}).get("name") or ""

    def field_info(f: dict[str, Any]) -> dict[str, Any]:
        args = []
        for a in f.get("args") or []:
            args.append({"name": a.get("name"), "type": _type_to_str(a.get("type")), "required": _is_required_arg(a), "default": a.get("defaultValue")})
        return {
            "name": f.get("name"), "description": (f.get("description") or "")[:300],
            "type": _type_to_str(f.get("type")), "args": args,
            "required_args": [a["name"] for a in args if a["required"]],
        }

    for t in types_raw:
        if not isinstance(t, dict):
            continue
        name = t.get("name") or ""
        if name.startswith("__"):
            continue
        fields = [field_info(f) for f in (t.get("fields") or []) if isinstance(f, dict)]
        entry = {
            "name": name, "kind": t.get("kind"), "description": (t.get("description") or "")[:200],
            "fields": fields[:200],
            "enum_values": [e.get("name") for e in (t.get("enumValues") or []) if isinstance(e, dict)][:100],
            "input_fields": [{"name": i.get("name"), "type": _type_to_str(i.get("type"))} for i in (t.get("inputFields") or []) if isinstance(i, dict)],
            "possible_types": [p.get("name") for p in (t.get("possibleTypes") or []) if isinstance(p, dict)],
        }
        types.append(entry)
        if name == query_name:
            queries = fields
        elif name == mutation_name:
            mutations = fields
    base.update({
        "enabled": True,
        "query_type": query_name,
        "mutation_type": mutation_name or None,
        "subscription_type": subscription_name or None,
        "queries": queries,
        "mutations": mutations,
        "types": types,
        "directives": [d.get("name") for d in (schema.get("directives") or []) if isinstance(d, dict)],
        "raw": schema,
    })
    return base


def schema_to_sdl(schema: dict[str, Any]) -> str:
    """Konversi hasil introspection ke SDL ringkas (best-effort)."""
    if not schema or not schema.get("enabled"):
        return ""
    raw = schema.get("raw") or {}
    lines: list[str] = []
    for t in raw.get("types") or []:
        if not isinstance(t, dict):
            continue
        name = t.get("name") or ""
        if name.startswith("__") or t.get("kind") in ("SCALAR", None):
            continue
        kind = t.get("kind")
        if kind == "ENUM":
            vals = " ".join(str(v.get("name")) for v in (t.get("enumValues") or []) if isinstance(v, dict))
            lines.append(f"enum {name} {{ {vals} }}")
        elif kind == "INPUT_OBJECT":
            fields = []
            for f in t.get("inputFields") or []:
                if isinstance(f, dict):
                    fields.append(f"  {f.get('name')}: {_type_to_str(f.get('type'))}")
            lines.append(f"input {name} {{\n" + "\n".join(fields) + "\n}")
        elif kind == "INTERFACE":
            fields = [f"  {f.get('name')}: {_type_to_str(f.get('type'))}" for f in (t.get("fields") or []) if isinstance(f, dict)]
            lines.append(f"interface {name} {{\n" + "\n".join(fields) + "\n}")
        elif kind == "UNION":
            pts = " | ".join(str(p.get("name")) for p in (t.get("possibleTypes") or []) if isinstance(p, dict))
            lines.append(f"union {name} = {pts}")
        elif kind == "OBJECT":
            fields = []
            for f in t.get("fields") or []:
                if not isinstance(f, dict):
                    continue
                args = ", ".join(f"{a.get('name')}: {_type_to_str(a.get('type'))}" for a in (f.get("args") or []) if isinstance(a, dict))
                arg_s = f"({args})" if args else ""
                fields.append(f"  {f.get('name')}{arg_s}: {_type_to_str(f.get('type'))}")
            prefix = ""
            if name == (schema.get("query_type") or ""):
                prefix = "type Query"
            elif name == (schema.get("mutation_type") or ""):
                prefix = "type Mutation"
            else:
                prefix = f"type {name}"
            lines.append(prefix + " {\n" + "\n".join(fields) + "\n}")
    return "\n\n".join(lines)


def generate_benign_queries(schema: dict[str, Any], *, max_queries: int = 12) -> list[dict[str, Any]]:
    """Buat query aman: field tanpa argumen wajib, dibatasi jumlah dan kedalaman."""
    out: list[dict[str, Any]] = [{"query": "{__typename}", "label": "typename", "kind": "query"}]
    if not schema or not schema.get("enabled"):
        return out
    for f in schema.get("queries") or []:
        if len(out) >= max_queries:
            break
        if f.get("required_args"):
            continue
        name = f.get("name") or ""
        if not name or name.startswith("__"):
            continue
        if name in ("node", "nodes"):
            continue
        out.append({"query": "{ " + name + " }", "label": f"query:{name}", "kind": "query", "field": name})
    if schema.get("mutation_type") and len(out) < max_queries:
        out.append({"query": "mutation { __typename }", "label": "mutation:typename", "kind": "mutation"})
    return out[:max_queries]


async def fuzz_graphql(client: HttpClient, endpoint: str, schema: dict[str, Any] | None = None, *,
                       max_queries: int = 12, log: Callable[[str], None] | None = None) -> dict[str, Any]:
    """Kirim query ringan (hanya field tanpa argumen wajib; tanpa mutation field nyata)."""
    queries = generate_benign_queries(schema or {}, max_queries=max_queries)
    results: list[dict[str, Any]] = []
    blocked = False
    for item in queries:
        started = time.monotonic()
        try:
            resp = await _post_query(client, endpoint, item["query"], timeout=15.0)
        except RequestBudgetExceeded:
            break
        except Exception as exc:
            results.append({**item, "status": 0, "ok": False, "error": str(exc)[:200]})
            continue
        elapsed = int((time.monotonic() - started) * 1000)
        errors: list[str] = []
        ok = False
        excerpt = ""
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            ok = resp.status_code == 200 and not payload.get("errors") and payload.get("data") is not None
            for e in (payload.get("errors") or [])[:5]:
                errors.append(str(e.get("message") if isinstance(e, dict) else e)[:200])
            if payload.get("data") is not None:
                excerpt = json.dumps(payload.get("data"), ensure_ascii=False, default=str)[:400]
        else:
            excerpt = (resp.text or "")[:200]
        if resp.status_code == 429:
            blocked = True
        results.append({**item, "status": resp.status_code, "ok": ok, "errors": errors, "data_excerpt": excerpt, "duration_ms": elapsed})
        if blocked:
            break
    if log:
        ok_count = sum(1 for r in results if r.get("ok"))
        log(f"  graphql fuzz {endpoint}: {len(results)} query dikirim, {ok_count} sukses")
    return {"endpoint": endpoint, "queries": results, "rate_limited": blocked}


async def run_graphql(
    client: HttpClient,
    base_url: str,
    *,
    endpoints: list[str] | None = None,
    fuzz: bool = True,
    max_queries: int = 12,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    base = normalize_url(base_url if "://" in base_url else "https://" + base_url)
    if not base:
        raise ValueError(f"URL tidak valid: {base_url}")
    root = base.rstrip("/") + "/"
    candidates: list[str] = []
    for e in (endpoints or DEFAULT_PATHS):
        url = e if e.startswith(("http://", "https://")) else urljoin(root, e.lstrip("/"))
        if url not in candidates:
            candidates.append(url)
    report: dict[str, Any] = {"base": base, "candidates": candidates, "endpoints": [], "assets": [], "fuzz_results": []}
    for url in candidates:
        try:
            det = await detect_graphql_endpoint(client, url)
        except RequestBudgetExceeded:
            report["budget_hit"] = True
            break
        if not det.get("is_graphql"):
            continue
        entry: dict[str, Any] = {"url": url, "detection": det, "introspection": None, "sdl": "", "endpoint_kind": "api"}
        try:
            intro = await introspect(client, url)
        except RequestBudgetExceeded:
            report["budget_hit"] = True
            report["endpoints"].append(entry)
            break
        entry["introspection"] = {k: v for k, v in intro.items() if k != "raw"}
        entry["sdl"] = schema_to_sdl(intro)
        report["endpoints"].append(entry)
        kind = "graphql"
        meta = {"source": "graphql", "introspection": bool(intro.get("enabled")), "queries": len(intro.get("queries") or []), "mutations": len(intro.get("mutations") or [])}
        report["assets"].append({"kind": "endpoint", "value": url, "meta": meta})
        if log:
            if intro.get("enabled"):
                log(f"  GraphQL endpoint: {url} — introspection AKTIF ({len(intro.get('queries') or [])} query, {len(intro.get('mutations') or [])} mutation, {len(intro.get('types') or [])} tipe)")
            else:
                log(f"  GraphQL endpoint: {url} — introspection tidak tersedia ({intro.get('note') or (intro.get('errors') or ['-'])[0]})")
        if fuzz:
            try:
                fz = await fuzz_graphql(client, url, intro if intro.get("enabled") else None, max_queries=max_queries, log=log)
            except RequestBudgetExceeded:
                report["budget_hit"] = True
                break
            report["fuzz_results"].append(fz)
    return report


def graphql_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for ep in report.get("endpoints") or []:
        url = ep["url"]
        intro = ep.get("introspection") or {}
        if intro.get("enabled"):
            q = [x.get("name") for x in intro.get("queries") or []]
            m = [x.get("name") for x in intro.get("mutations") or []]
            findings.append(Finding(
                target=target, module="webscan/graphql",
                name="GraphQL introspection aktif (schema terekspos)",
                severity="low", confidence="high",
                evidence=(
                    f"Endpoint: {url}\nQuery type: {intro.get('query_type')}\nMutation type: {intro.get('mutation_type')}\n"
                    f"Query ({len(q)}): {', '.join(str(x) for x in q[:25])}\nMutation ({len(m)}): {', '.join(str(x) for x in m[:25])}\n"
                    f"Total tipe: {len(intro.get('types') or [])}"
                ),
                remediation=(
                    "Nonaktifkan introspection di produksi, terapkan depth/complexity limit, rate limit, "
                    "dan otorisasi per-field untuk mutation sensitif."
                ),
                cwe="CWE-200", cvss=5.3,
                meta={"endpoint": url, "queries": len(q), "mutations": len(m)},
            ))
        else:
            findings.append(Finding(
                target=target, module="webscan/graphql",
                name="Endpoint GraphQL terdeteksi",
                severity="info", confidence="high",
                evidence=f"Endpoint: {url}\nMode deteksi: {ep.get('detection', {}).get('mode')}\nIntrospection: tidak aktif/terbatas\nCatatan: {(intro.get('note') or (intro.get('errors') or ['-'])[0])}",
                remediation="Pastikan introspection dimatikan, pembatasan query kompleks aktif, dan endpoint tidak membocorkan data tanpa autentikasi.",
                cwe="CWE-200", meta={"endpoint": url},
            ))
    return findings
