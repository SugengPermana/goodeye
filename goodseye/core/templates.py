"""YAML template engine: validasi schema, render variabel, attack mode, matchers, extractors, runner.

Keamanan: tidak ada eksekusi kode/shell. Request hanya lewat HttpClient
(scope + rate limit + budget ditegakkan). Template ``intrusive: true`` wajib
diizinkan eksplisit.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import itertools
import json
import random
import re
import string
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator
from urllib.parse import urlparse

import httpx

from .findings import Finding, normalize_severity
from .http import HttpClient, RequestBudgetExceeded

ALLOWED_METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
ALLOWED_MATCHER_TYPES = {"status", "word", "regex", "size", "header", "binary", "dsl", "oob", "time"}
ALLOWED_EXTRACTOR_TYPES = {"regex", "json", "kval"}
ATTACK_MODES = {"sniper", "pitchfork", "clusterbomb", "batteringram"}
_VAR_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
_DSL_MAX_LEN = 4000


class TemplateError(ValueError):
    def __init__(self, errors: list[str] | str):
        self.errors = [errors] if isinstance(errors, str) else list(errors)
        super().__init__("; ".join(self.errors))


# --------------------------------------------------------------------------
# Normalisasi & validasi
# --------------------------------------------------------------------------
def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def validate_template(data: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(data, dict):
        return ["template harus berupa mapping YAML"]
    tid = data.get("id")
    if not isinstance(tid, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{1,80}", tid or ""):
        errors.append("id wajib ada dan hanya boleh berisi huruf/angka/._- (2–80 karakter)")
    info = data.get("info")
    if not isinstance(info, dict):
        errors.append("info wajib berupa mapping")
        info = {}
    if not str(info.get("name") or "").strip():
        errors.append("info.name wajib diisi")
    sev = str(info.get("severity") or "").strip().lower()
    if sev not in {"info", "low", "medium", "high", "critical", "informational", "moderate"}:
        errors.append("info.severity wajib salah satu: info/low/medium/high/critical")
    if info.get("tags") is not None and not isinstance(info.get("tags"), (list, str)):
        errors.append("info.tags harus list atau string")
    if info.get("cvss") is not None:
        try:
            cv = float(info["cvss"])
            if not 0 <= cv <= 10:
                errors.append("info.cvss harus 0–10")
        except (TypeError, ValueError):
            errors.append("info.cvss harus angka")

    requests = data.get("requests") if data.get("requests") is not None else data.get("http")
    if not isinstance(requests, list) or not requests:
        errors.append("requests wajib berupa list dan berisi minimal satu request")
        return errors

    for idx, req in enumerate(requests):
        p = f"requests[{idx}]"
        if not isinstance(req, dict):
            errors.append(f"{p} harus berupa mapping")
            continue
        method = str(req.get("method") or "GET").upper()
        if method not in ALLOWED_METHODS:
            errors.append(f"{p}.method tidak didukung: {method}")
        path = req.get("path")
        if path is None and not req.get("raw"):
            errors.append(f"{p}.path wajib ada")
        if isinstance(path, list) and not all(isinstance(x, str) for x in path):
            errors.append(f"{p}.path list harus berisi string")
        elif path is not None and not isinstance(path, (str, list)):
            errors.append(f"{p}.path harus string atau list string")
        if req.get("headers") is not None and not isinstance(req.get("headers"), (dict, list)):
            errors.append(f"{p}.headers harus mapping atau list 'Nama: nilai'")
        if req.get("payloads") is not None and not isinstance(req.get("payloads"), dict):
            errors.append(f"{p}.payloads harus mapping nama→list nilai")
        attack = str(req.get("attack") or "").lower()
        if attack and attack not in ATTACK_MODES:
            errors.append(f"{p}.attack tidak dikenal: {attack}")
        if req.get("payloads") and not attack:
            errors.append(f"{p}.attack wajib diisi bila payloads dipakai ({'/'.join(sorted(ATTACK_MODES))})")
        matchers = req.get("matchers")
        if matchers is None or (isinstance(matchers, list) and not matchers):
            if not req.get("extractors"):
                errors.append(f"{p}.matchers wajib berisi minimal satu matcher")
        if matchers is not None and not isinstance(matchers, list):
            errors.append(f"{p}.matchers harus list")
            matchers = []
        for j, m in enumerate(matchers or []):
            mp = f"{p}.matchers[{j}]"
            if not isinstance(m, dict):
                errors.append(f"{mp} harus mapping")
                continue
            mtype = str(m.get("type") or "").lower()
            if mtype not in ALLOWED_MATCHER_TYPES:
                errors.append(f"{mp}.type tidak dikenal: {mtype or '(kosong)'}")
                continue
            if mtype == "status":
                vals = _as_list(m.get("status"))
                if not vals:
                    errors.append(f"{mp}.status wajib diisi")
                for v in vals:
                    if not _valid_status_expr(v):
                        errors.append(f"{mp}.status tidak valid: {v}")
            elif mtype == "word":
                if not _as_list(m.get("words")):
                    errors.append(f"{mp}.words wajib diisi")
            elif mtype == "regex":
                for rx in _as_list(m.get("regex")):
                    try:
                        re.compile(str(rx))
                    except re.error as exc:
                        errors.append(f"{mp}.regex tidak valid ({rx}): {exc}")
            elif mtype == "size":
                vals = _as_list(m.get("size"))
                if not vals or not all(str(v).lstrip("-").isdigit() for v in vals):
                    errors.append(f"{mp}.size harus berisi angka")
            elif mtype == "dsl":
                if not _as_list(m.get("dsl")):
                    errors.append(f"{mp}.dsl wajib diisi")
            elif mtype == "time":
                try:
                    if float(m.get("time_ms", m.get("time", 0))) <= 0:
                        raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"{mp}.time_ms wajib angka > 0")
            elif mtype == "oob":
                for proto in _as_list(m.get("protocol")):
                    if str(proto).lower() not in {"dns", "http", "smtp", "ldap", "ftp", "responder", "smtp", "any"}:
                        errors.append(f"{mp}.protocol tidak dikenal: {proto}")
            elif mtype == "binary":
                for hx in _as_list(m.get("binary")):
                    try:
                        bytes.fromhex(str(hx))
                    except ValueError:
                        errors.append(f"{mp}.binary harus hex valid")
            elif mtype == "header":
                hdr = m.get("headers") if isinstance(m.get("headers"), dict) else None
                if not hdr:
                    errors.append(f"{mp}.headers wajib mapping nama→pola")
        extractors = req.get("extractors")
        if extractors is not None and not isinstance(extractors, list):
            errors.append(f"{p}.extractors harus list")
        for j, ex in enumerate(extractors or []):
            ep = f"{p}.extractors[{j}]"
            if not isinstance(ex, dict):
                errors.append(f"{ep} harus mapping")
                continue
            etype = str(ex.get("type") or "").lower()
            if etype not in ALLOWED_EXTRACTOR_TYPES:
                errors.append(f"{ep}.type tidak dikenal: {etype or '(kosong)'}")
            if not str(ex.get("name") or "").strip():
                errors.append(f"{ep}.name wajib diisi")
            if etype == "regex":
                for rx in _as_list(ex.get("regex")):
                    try:
                        re.compile(str(rx))
                    except re.error as exc:
                        errors.append(f"{ep}.regex tidak valid: {exc}")
            if etype == "json" and not _as_list(ex.get("json")):
                errors.append(f"{ep}.json wajib diisi")
            if etype == "kval" and not _as_list(ex.get("kval")):
                errors.append(f"{ep}.kval wajib diisi")
    return errors


def _valid_status_expr(value: Any) -> bool:
    s = str(value).strip()
    m = re.fullmatch(r"(\d{3})(?:\s*-\s*(\d{3}))?", s)
    if not m:
        return False
    a = int(m.group(1))
    b = int(m.group(2)) if m.group(2) else a
    return 100 <= a <= 599 and 100 <= b <= 599 and a <= b


def normalize_template(data: dict) -> dict:
    """Validasi + normalisasi bentuk template (tidak memodifikasi input asli)."""
    errors = validate_template(data)
    if errors:
        raise TemplateError(errors)
    tpl = json.loads(json.dumps(data))  # deep copy aman untuk tipe YAML
    requests = tpl.get("requests") if tpl.get("requests") is not None else tpl.get("http")
    info = tpl["info"]
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = [t.strip() for t in tags.split(",") if t.strip()]
    info["tags"] = list(tags or [])
    info["severity"] = normalize_severity(info.get("severity"))
    info["intrusive"] = bool(info.get("intrusive") or tpl.get("intrusive") or False)
    info.setdefault("author", [])
    if isinstance(info["author"], str):
        info["author"] = [info["author"]]
    norm_reqs = []
    for req in requests:
        r = dict(req)
        r["method"] = str(r.get("method") or "GET").upper()
        path = r.get("path", [])
        r["path"] = [path] if isinstance(path, str) else list(path or [])
        headers = r.get("headers")
        if isinstance(headers, list):
            hd = {}
            for line in headers:
                if isinstance(line, str) and ":" in line:
                    k, _, v = line.partition(":")
                    hd[k.strip()] = v.strip()
            headers = hd
        r["headers"] = dict(headers or {})
        matchers = []
        for m in r.get("matchers") or []:
            mm = dict(m)
            mm["type"] = str(mm["type"]).lower()
            matchers.append(mm)
        r["matchers"] = matchers
        r["matchers-condition"] = str(r.get("matchers-condition") or "or").lower()
        r["attack"] = str(r.get("attack") or ("batteringram" if r.get("payloads") else "")).lower()
        ext = []
        for e in r.get("extractors") or []:
            ee = dict(e)
            ee["type"] = str(ee["type"]).lower()
            ext.append(ee)
        r["extractors"] = ext
        norm_reqs.append(r)
    tpl["requests"] = norm_reqs
    tpl.pop("http", None)
    return tpl


# --------------------------------------------------------------------------
# Render variabel
# --------------------------------------------------------------------------
def render_template(text: str | None, variables: dict[str, Any]) -> str:
    if text is None:
        return ""
    lookup: dict[str, Any] = {}
    for k, v in variables.items():
        lookup[str(k)] = v
        lookup[str(k).lower()] = v

    def repl(m: re.Match) -> str:
        key = m.group(1).strip()
        if key in lookup:
            return str(lookup[key])
        low = key.lower()
        # alias umum gaya nuclei
        low = {"baseurl": "baseurl", "rooturl": "rooturl", "hostname": "hostname", "host": "host", "port": "port", "scheme": "scheme", "path": "path", "randstr": "randstr"}.get(low, low)
        if low in lookup:
            return str(lookup[low])
        return m.group(0)

    return _VAR_RE.sub(repl, str(text))


def base_variables(base_url: str) -> dict[str, str]:
    parsed = urlparse(base_url if "://" in base_url else "http://" + base_url)
    scheme = parsed.scheme or "http"
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    netloc = parsed.netloc or host
    base = f"{scheme}://{netloc}"
    return {
        "BaseURL": base,
        "RootURL": base,
        "Hostname": host,
        "Host": netloc,
        "Port": str(port),
        "Scheme": scheme,
        "Path": parsed.path or "",
    }


def randstr(n: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "".join(random.choice(alphabet) for _ in range(n))


def iter_payload_combos(payloads: dict[str, list] | None, attack: str) -> Iterator[dict[str, str]]:
    if not payloads:
        yield {}
        return
    keys = list(payloads.keys())
    values = {k: [str(v) for v in _as_list(payloads[k])] for k in keys}
    attack = (attack or "batteringram").lower()
    if attack == "sniper":
        for k in keys:
            for v in values[k]:
                combo = {kk: "" for kk in keys}
                combo[k] = v
                yield combo
    elif attack == "pitchfork":
        n = min(len(values[k]) for k in keys)
        for i in range(n):
            yield {k: values[k][i] for k in keys}
    elif attack == "clusterbomb":
        for combo in itertools.product(*(values[k] for k in keys)):
            yield dict(zip(keys, combo))
    else:  # batteringram: satu payload untuk semua posisi
        for v in values[keys[0]]:
            yield {k: v for k in keys}


# --------------------------------------------------------------------------
# DSL sandbox (ast whitelist, tanpa attribute access / import / eval)
# --------------------------------------------------------------------------
def _dsl_contains(hay: Any, needle: Any) -> bool:
    try:
        return str(needle) in str(hay)
    except Exception:
        return False


def _dsl_regex(pattern: Any, value: Any) -> bool:
    try:
        return re.search(str(pattern), str(value)) is not None
    except re.error:
        return False


def _dsl_b64(text: Any) -> str:
    return base64.b64encode(str(text).encode("utf-8", "replace")).decode("ascii")


_SAFE_FUNCS: dict[str, Any] = {
    "len": len,
    "contains": _dsl_contains,
    "icontains": lambda hay, needle: str(needle).lower() in str(hay).lower(),
    "contains_any": lambda hay, *needles: any(str(n) in str(hay) for n in needles),
    "contains_all": lambda hay, *needles: all(str(n) in str(hay) for n in needles),
    "regex": _dsl_regex,
    "tolower": lambda v: str(v).lower(),
    "toupper": lambda v: str(v).upper(),
    "starts_with": lambda v, p: str(v).startswith(str(p)),
    "ends_with": lambda v, p: str(v).endswith(str(p)),
    "md5": lambda v: hashlib.md5(str(v).encode("utf-8", "replace")).hexdigest(),
    "sha256": lambda v: hashlib.sha256(str(v).encode("utf-8", "replace")).hexdigest(),
    "base64": _dsl_b64,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
    "abs": abs,
    "min": min,
    "max": max,
    "any": any,
    "all": all,
}


def _eval_node(node: ast.AST, ctx: dict[str, Any]) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, ctx)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (str, int, float, bool, type(None))):
            return node.value
        raise ValueError("konstanta tidak didukung")
    if isinstance(node, ast.Name):
        if node.id in ctx:
            return ctx[node.id]
        if node.id == "true":
            return True
        if node.id == "false":
            return False
        raise ValueError(f"nama tidak dikenal: {node.id}")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            val: Any = True
            for v in node.values:
                val = _eval_node(v, ctx)
                if not val:
                    return val
            return val
        val = False
        for v in node.values:
            val = _eval_node(v, ctx)
            if val:
                return val
        return val
    if isinstance(node, ast.UnaryOp):
        v = _eval_node(node.operand, ctx)
        if isinstance(node.op, ast.Not):
            return not v
        if isinstance(node.op, ast.USub):
            return -v
        raise ValueError("unary operator tidak didukung")
    if isinstance(node, ast.BinOp):
        left = _eval_node(node.left, ctx)
        right = _eval_node(node.right, ctx)
        if isinstance(node.op, ast.Add):
            res = left + right
            if isinstance(res, str) and len(res) > 200_000:
                raise ValueError("hasil string terlalu panjang")
            return res
        if isinstance(node.op, ast.Sub):
            return left - right
        if isinstance(node.op, ast.Mult):
            if isinstance(left, (str, list)) and isinstance(right, int) and abs(right) > 10_000:
                raise ValueError("perkalian terlalu besar")
            return left * right
        if isinstance(node.op, ast.Div):
            return left / right
        if isinstance(node.op, ast.FloorDiv):
            return left // right
        if isinstance(node.op, ast.Mod):
            return left % right
        raise ValueError("operator tidak didukung")
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, ctx)
        for op, comp in zip(node.ops, node.comparators):
            right = _eval_node(comp, ctx)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right
            elif isinstance(op, ast.LtE):
                ok = left <= right
            elif isinstance(op, ast.Gt):
                ok = left > right
            elif isinstance(op, ast.GtE):
                ok = left >= right
            elif isinstance(op, ast.In):
                ok = left in right
            elif isinstance(op, ast.NotIn):
                ok = left not in right
            else:
                raise ValueError("operator perbandingan tidak didukung")
            if not ok:
                return False
            left = right
        return True
    if isinstance(node, ast.IfExp):
        return _eval_node(node.body, ctx) if _eval_node(node.test, ctx) else _eval_node(node.orelse, ctx)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [_eval_node(e, ctx) for e in node.elts]
    if isinstance(node, ast.Dict):
        return {_eval_node(k, ctx): _eval_node(v, ctx) for k, v in zip(node.keys, node.values) if k is not None}
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.func.id not in _SAFE_FUNCS:
            raise ValueError("fungsi tidak diizinkan")
        if node.keywords:
            raise ValueError("keyword args tidak didukung")
        args = [_eval_node(a, ctx) for a in node.args]
        return _SAFE_FUNCS[node.func.id](*args)
    raise ValueError(f"syntax tidak diizinkan: {type(node).__name__}")


def safe_eval_dsl(expr: str, ctx: dict[str, Any]) -> bool:
    try:
        if not expr or len(expr) > _DSL_MAX_LEN:
            return False
        tree = ast.parse(expr, mode="eval")
        return bool(_eval_node(tree, ctx))
    except Exception:
        return False


# --------------------------------------------------------------------------
# Matchers & extractors
# --------------------------------------------------------------------------
@dataclass
class MatchContext:
    status_code: int
    headers: dict[str, str]
    body: bytes
    duration_ms: float = 0.0
    oob: list[dict] = field(default_factory=list)
    url: str = ""

    @property
    def body_text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    @property
    def header_text(self) -> str:
        return "\n".join(f"{k}: {v}" for k, v in self.headers.items())

    def part_text(self, part: str | None) -> str:
        part = (part or "body").lower()
        if part == "header":
            return self.header_text
        if part == "all":
            return self.header_text + "\n" + self.body_text
        return self.body_text


def _status_match(value: Any, expr: Any) -> bool:
    s = str(expr).strip()
    m = re.fullmatch(r"(\d{3})(?:\s*-\s*(\d{3}))?", s)
    if not m:
        return False
    a = int(m.group(1))
    b = int(m.group(2)) if m.group(2) else a
    return a <= int(value) <= b


def _combine(results: list[bool], condition: str, default: str = "or") -> bool:
    cond = (condition or default).lower()
    if not results:
        return False
    return all(results) if cond == "and" else any(results)


def evaluate_matcher(matcher: dict, ctx: MatchContext) -> tuple[bool, str]:
    mtype = str(matcher.get("type") or "").lower()
    matched = False
    detail = ""
    if mtype == "status":
        allowed = _as_list(matcher.get("status"))
        matched = any(_status_match(ctx.status_code, s) for s in allowed)
        detail = f"status {ctx.status_code} in {allowed}"
    elif mtype == "word":
        words = [str(w) for w in _as_list(matcher.get("words"))]
        text = ctx.part_text(matcher.get("part"))
        if matcher.get("case-insensitive") or matcher.get("case_insensitive"):
            text_cmp = text.lower()
            wlist = [w.lower() for w in words]
        else:
            text_cmp, wlist = text, words
        results = [w in text_cmp for w in wlist]
        matched = _combine(results, matcher.get("condition"), "or")
        detail = f"word match {sum(results)}/{len(results)}"
    elif mtype == "regex":
        patterns = [str(p) for p in _as_list(matcher.get("regex"))]
        text = ctx.part_text(matcher.get("part"))
        flags = re.MULTILINE
        if matcher.get("case-insensitive") or matcher.get("case_insensitive"):
            flags |= re.IGNORECASE
        results = []
        for p in patterns:
            try:
                results.append(re.search(p, text, flags) is not None)
            except re.error:
                results.append(False)
        matched = _combine(results, matcher.get("condition"), "or")
        detail = f"regex match {sum(results)}/{len(results)}"
    elif mtype == "size":
        sizes = {int(s) for s in _as_list(matcher.get("size"))}
        matched = len(ctx.body) in sizes
        detail = f"size {len(ctx.body)} in {sorted(sizes)}"
    elif mtype == "header":
        hdrs = {k.lower(): v for k, v in ctx.headers.items()}
        wanted = matcher.get("headers") if isinstance(matcher.get("headers"), dict) else {}
        results = []
        for name, pattern in wanted.items():
            val = hdrs.get(str(name).lower())
            if val is None:
                results.append(False)
                continue
            if pattern in (None, "", "*"):
                results.append(True)
                continue
            try:
                results.append(re.search(str(pattern), val, re.IGNORECASE) is not None)
            except re.error:
                results.append(str(pattern).lower() in val.lower())
        matched = all(results) if results else False
        detail = f"header match {sum(results)}/{len(results)}"
    elif mtype == "binary":
        results = []
        for hx in _as_list(matcher.get("binary")):
            try:
                results.append(bytes.fromhex(str(hx)) in ctx.body)
            except ValueError:
                results.append(False)
        matched = _combine(results, matcher.get("condition"), "or")
        detail = f"binary match {sum(results)}/{len(results)}"
    elif mtype == "dsl":
        exprs = [str(e) for e in _as_list(matcher.get("dsl"))]
        headers_lower = {k.lower(): v for k, v in ctx.headers.items()}
        dsl_ctx = {
            "status_code": ctx.status_code,
            "body": ctx.body_text,
            "headers": headers_lower,
            "content_length": len(ctx.body),
            "duration": ctx.duration_ms,
            "protocol": (ctx.oob[0].get("protocol") if ctx.oob else ""),
            "true": True,
            "false": False,
        }
        results = [safe_eval_dsl(e, dsl_ctx) for e in exprs]
        matched = _combine(results, matcher.get("condition"), "and")
        detail = f"dsl {sum(results)}/{len(results)}"
    elif mtype == "time":
        threshold = float(matcher.get("time_ms", matcher.get("time", 0)) or 0)
        matched = ctx.duration_ms >= threshold
        detail = f"duration {ctx.duration_ms:.0f}ms >= {threshold:.0f}ms"
    elif mtype == "oob":
        protocols = [str(p).lower() for p in _as_list(matcher.get("protocol"))] or ["dns", "http"]
        hits = [o for o in ctx.oob if str(o.get("protocol", "")).lower() in protocols or "any" in protocols]
        matched = bool(hits)
        detail = f"oob interactions {len(hits)}"
    if matcher.get("negative"):
        matched = not matched
        detail = "negated " + detail
    return matched, detail


def evaluate_matchers(matchers: list[dict], condition: str, ctx: MatchContext) -> tuple[bool, list[str]]:
    if not matchers:
        return False, []
    results: list[bool] = []
    details: list[str] = []
    for m in matchers:
        ok, detail = evaluate_matcher(m, ctx)
        results.append(ok)
        details.append(f"{'✓' if ok else '✗'} {m.get('type')}: {detail}")
    return _combine(results, condition, "or"), details


def _dig_json(data: Any, path: str) -> Any:
    node = data
    for part in [p for p in str(path).replace("[", ".").replace("]", "").split(".") if p != ""]:
        if isinstance(node, dict):
            if part not in node:
                return None
            node = node[part]
        elif isinstance(node, list):
            if part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                return None
        else:
            return None
    return node


def run_extractor(ext: dict, ctx: MatchContext) -> list[str]:
    etype = str(ext.get("type") or "").lower()
    out: list[str] = []
    if etype == "regex":
        text = ctx.part_text(ext.get("part"))
        flags = re.MULTILINE
        if ext.get("case-insensitive"):
            flags |= re.IGNORECASE
        group = ext.get("group")
        for pattern in _as_list(ext.get("regex")):
            try:
                for m in re.finditer(str(pattern), text, flags):
                    if group is not None:
                        try:
                            val = m.group(int(group))
                        except (IndexError, ValueError):
                            val = None
                    else:
                        val = m.group(1) if m.groups() else m.group(0)
                    if val is not None:
                        out.append(str(val))
            except re.error:
                continue
    elif etype == "json":
        try:
            data = json.loads(ctx.body_text)
        except ValueError:
            data = None
        if data is not None:
            for path in _as_list(ext.get("json")):
                val = _dig_json(data, str(path))
                if val is None:
                    continue
                if isinstance(val, list):
                    out.extend(str(v) for v in val if isinstance(v, (str, int, float, bool)))
                elif isinstance(val, dict):
                    out.append(json.dumps(val, ensure_ascii=False))
                else:
                    out.append(str(val))
    elif etype == "kval":
        wanted = [str(k).lower() for k in _as_list(ext.get("kval"))]
        for line in ctx.body_text.splitlines():
            for sep in (":", "="):
                if sep in line:
                    k, _, v = line.partition(sep)
                    if k.strip().lower() in wanted:
                        out.append(v.strip())
                    break
    # dedupe, batasi panjang
    seen: set[str] = set()
    result: list[str] = []
    for item in out:
        item = item[:2000]
        if item and item not in seen:
            seen.add(item)
            result.append(item)
    return result[:50]


# --------------------------------------------------------------------------
# Runner
# --------------------------------------------------------------------------
class _BudgetReached(Exception):
    pass


class TemplateRunner:
    def __init__(
        self,
        client: HttpClient,
        *,
        oob_manager: Any = None,
        oob_wait: float = 8.0,
        allow_intrusive: bool = False,
        max_requests: int = 200,
        scan_id: int | None = None,
        log=None,
    ):
        self.client = client
        self.oob = oob_manager
        self.oob_wait = float(oob_wait)
        self.allow_intrusive = bool(allow_intrusive)
        self.max_requests = int(max_requests or 200)
        self.scan_id = scan_id
        self.log = log or (lambda msg: None)

    def _has_oob_placeholder(self, req: dict) -> bool:
        blob = json.dumps(req)
        return "{{oob." in blob.replace(" ", "").lower() or any(
            str(m.get("type", "")).lower() == "oob" for m in req.get("matchers") or []
        )

    async def run(self, template: dict, base_url: str) -> list[Finding]:
        tpl = normalize_template(template)
        info = tpl["info"]
        if info.get("intrusive") and not self.allow_intrusive:
            raise TemplateError(
                f"template '{tpl['id']}' bertanda intrusive dan tidak diizinkan (aktifkan allow_intrusive)"
            )
        findings: list[Finding] = []
        seen_keys: set[tuple[str, str]] = set()
        sent = 0
        oob_session = None
        try:
            for req in tpl["requests"]:
                method = req["method"]
                base_vars = base_variables(base_url)
                need_oob = self._has_oob_placeholder(req)
                if need_oob and self.oob is not None and oob_session is None:
                    oob_session = await self.oob.create_session(scan_id=self.scan_id)
                headers_tpl = req.get("headers") or {}
                body_tpl = req.get("body")
                if isinstance(body_tpl, (dict, list)):
                    body_tpl = json.dumps(body_tpl, ensure_ascii=False)
                payloads = req.get("payloads") or {}
                combos = list(iter_payload_combos(payloads, req.get("attack") or "batteringram"))
                max_combos = max(1, self.max_requests // max(1, len(req["path"])))
                if len(combos) > max_combos:
                    combos = combos[:max_combos]
                stop_template = False
                for combo in combos:
                    for path_tpl in req["path"]:
                        if sent >= self.max_requests:
                            raise _BudgetReached
                        variables: dict[str, Any] = dict(base_vars)
                        variables["randstr"] = randstr()
                        variables.update(combo)
                        oob_tokens: set[str] = set()
                        if need_oob and oob_session is not None and self.oob is not None:
                            probe = self.oob.new_probe(oob_session)
                            variables["oob.url"] = probe["url"]
                            variables["oob.host"] = probe["host"]
                            variables["oob.token"] = probe["token"]
                            oob_tokens.add(probe["token"])
                        url = render_template(path_tpl, variables)
                        if "://" not in url:
                            url = render_template("{{BaseURL}}", variables).rstrip("/") + "/" + url.lstrip("/")
                        headers = {k: render_template(str(v), variables) for k, v in headers_tpl.items()}
                        body = render_template(body_tpl, variables) if body_tpl is not None else None
                        if body is not None and "content-type" not in {k.lower() for k in headers}:
                            stripped = body.lstrip()
                            if stripped.startswith(("{", "[")):
                                headers["Content-Type"] = "application/json"
                            elif "=" in body and "&" in body:
                                headers["Content-Type"] = "application/x-www-form-urlencoded"
                        started = time.monotonic()
                        try:
                            resp = await self.client.request(
                                method,
                                url,
                                headers=headers,
                                content=body.encode("utf-8") if body is not None else None,
                                follow_redirects=bool(req.get("redirects", False)),
                            )
                        except RequestBudgetExceeded:
                            raise _BudgetReached
                        duration_ms = (time.monotonic() - started) * 1000.0
                        sent += 1
                        ctx = MatchContext(
                            status_code=resp.status_code,
                            headers={k.lower(): v for k, v in resp.headers.items()},
                            body=resp.content,
                            duration_ms=duration_ms,
                            url=str(resp.request.url),
                        )
                        # extractors dulu (hasil bisa dipakai request berikutnya)
                        for ext in req.get("extractors") or []:
                            values = run_extractor(ext, ctx)
                            if values:
                                variables[str(ext["name"])] = values[0]
                                if len(values) > 1:
                                    variables[str(ext["name"]) + "_all"] = ",".join(values)
                        # OOB: tunggu interaksi bila ada matcher oob
                        if any(str(m.get("type", "")).lower() == "oob" for m in req["matchers"]):
                            if oob_session is not None and self.oob is not None and oob_tokens:
                                interactions = await self.oob.wait_for_tokens(
                                    oob_session, oob_tokens, timeout=self.oob_wait
                                )
                                ctx.oob = interactions
                        matched, details = evaluate_matchers(req["matchers"], req["matchers-condition"], ctx)
                        if matched:
                            key = (tpl["id"], base_url)
                            if key not in seen_keys:
                                seen_keys.add(key)
                                findings.append(self._build_finding(tpl, base_url, method, url, resp, ctx, details))
                            if req.get("stop-at-first-match") or tpl.get("stop-at-first-match"):
                                stop_template = True
                                break
                        if stop_template:
                            break
                    if stop_template:
                        break
                if stop_template:
                    break
        except _BudgetReached:
            self.log(f"template {tpl['id']}: batas {self.max_requests} request tercapai, dihentikan")
        finally:
            if oob_session is not None and self.oob is not None:
                try:
                    await self.oob.close_session(oob_session["id"])
                except Exception:
                    pass
        return findings

    def _build_finding(self, tpl: dict, base_url: str, method: str, url: str, resp: httpx.Response,
                       ctx: MatchContext, details: list[str]) -> Finding:
        info = tpl["info"]
        excerpt = ctx.body_text[:700]
        header_excerpt = "\n".join(f"{k}: {v}" for k, v in list(ctx.headers.items())[:12])
        evidence = (
            f"Request: {method} {url}\n"
            f"Response: HTTP {resp.status_code} ({ctx.duration_ms:.0f} ms, {len(ctx.body)} bytes)\n"
            f"Matcher:\n" + "\n".join(details) + "\n\n"
            f"Response headers:\n{header_excerpt}\n\nBody excerpt:\n{excerpt}"
        )
        refs = info.get("reference") or info.get("references") or []
        if isinstance(refs, str):
            refs = [refs]
        remediation = str(info.get("remediation") or "")
        if refs:
            remediation += "\nReferensi: " + ", ".join(str(r) for r in refs)
        return Finding(
            target=base_url,
            module=f"template:{tpl['id']}",
            name=str(info.get("name") or tpl["id"]),
            severity=info.get("severity") or "info",
            confidence="high",
            evidence=evidence,
            remediation=remediation.strip(),
            cwe=str(info.get("cwe") or ""),
            cvss=float(info["cvss"]) if info.get("cvss") is not None else None,
            meta={"template_id": tpl["id"], "tags": info.get("tags") or []},
        )
