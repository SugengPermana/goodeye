"""Generator laporan Goods Eye: HTML self-contained, JSON, dan Markdown.

Semua evidence/teks melewati ``redact_text`` sebelum masuk laporan. HTML tidak
memuat resource eksternal (CSS/ikon inline) sehingga aman diarsipkan/dibuka
offline. Branding: **Goods Eye · Developed by Geng**.
"""
from __future__ import annotations

import html
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from ... import config, db
from ...core import diff as diff_mod
from ...core.findings import SEVERITIES, list_findings, normalize_severity, severity_rank
from ...core.redaction import redact_text

BRAND = "Goods Eye"
TAGLINE = "Developed by Geng"
BRAND_LINE = f"{BRAND} · {TAGLINE}"
FORMATS = ("html", "json", "md", "markdown")
SEV_ORDER = list(reversed(SEVERITIES))  # critical → info

_SEV_LABEL = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Info",
}


# ---------------------------------------------------------------------------
# Data
# ---------------------------------------------------------------------------
def _safe_json_load(value: Any, default: Any) -> Any:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _scan_assets(scan_id: int, limit: int = 5000) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT kind, value, meta_json, created_at FROM assets WHERE scan_id = ? ORDER BY id LIMIT ?",
        (int(scan_id), int(limit)),
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        meta = _safe_json_load(r.get("meta_json"), {})
        if isinstance(meta, dict):
            meta = {k: (redact_text(v, 500) if isinstance(v, str) else v) for k, v in meta.items()}
        out.append({
            "kind": r.get("kind") or "asset",
            "value": redact_text(str(r.get("value") or ""), 2000),
            "meta": meta if isinstance(meta, dict) else {},
        })
    return out


def _clean_finding(row: dict[str, Any]) -> dict[str, Any]:
    sev = normalize_severity(row.get("severity"))
    return {
        "id": row.get("id"),
        "target": redact_text(str(row.get("target") or ""), 500),
        "module": redact_text(str(row.get("module") or ""), 120),
        "name": redact_text(str(row.get("name") or "Temuan"), 400),
        "severity": sev,
        "confidence": row.get("confidence") or "medium",
        "evidence": redact_text(str(row.get("evidence") or ""), 12000),
        "remediation": redact_text(str(row.get("remediation") or ""), 3000),
        "cwe": row.get("cwe") or "",
        "cvss": row.get("cvss"),
    }


def _severity_stats(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {s: 0 for s in reversed(SEVERITIES)}  # critical..info
    for f in findings:
        sev = normalize_severity(f.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _asset_stats(assets: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for a in assets:
        k = str(a.get("kind") or "asset")
        counts[k] = counts.get(k, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _risk_score(counts: dict[str, int]) -> int:
    weights = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    score = sum(weights.get(k, 0) * v for k, v in counts.items())
    return int(min(100, score))


def _find_related_diff(scan_row: dict[str, Any]) -> dict[str, Any] | None:
    """Cari diff tersimpan yang melibatkan scan ini sebagai to_scan."""
    try:
        engagement = scan_row.get("engagement") or ""
        if engagement:
            row = db.query_one(
                "SELECT from_scan, to_scan, engagement FROM asset_diffs WHERE to_scan = ? AND engagement = ? ORDER BY id DESC LIMIT 1",
                (scan_row["id"], engagement),
            )
        else:
            row = db.query_one(
                "SELECT from_scan, to_scan, engagement FROM asset_diffs WHERE to_scan = ? ORDER BY id DESC LIMIT 1",
                (scan_row["id"],),
            )
        if row and int(row["from_scan"]) != int(row["to_scan"]):
            return diff_mod.diff_scans(int(row["from_scan"]), int(row["to_scan"]),
                                       engagement=row.get("engagement") or engagement, save=False)
    except Exception:  # noqa: BLE001
        pass
    return None


def _live_previous_diff(scan_row: dict[str, Any]) -> dict[str, Any] | None:
    """Bila belum ada diff tersimpan, bandingkan dengan snapshot sebelumnya di engagement yang sama."""
    try:
        engagement = scan_row.get("engagement") or ""
        cur = int(scan_row["id"])
        if engagement:
            rows = db.query(
                "SELECT DISTINCT scan_id FROM asset_snapshots WHERE engagement = ? AND scan_id < ? ORDER BY scan_id DESC LIMIT 1",
                (engagement, cur),
            )
        else:
            rows = db.query(
                "SELECT DISTINCT scan_id FROM asset_snapshots WHERE scan_id < ? ORDER BY scan_id DESC LIMIT 1",
                (cur,),
            )
        has_cur = db.query_one("SELECT 1 AS x FROM asset_snapshots WHERE scan_id = ? LIMIT 1", (cur,))
        if rows and has_cur:
            return diff_mod.diff_scans(int(rows[0]["scan_id"]), cur, engagement=engagement, save=False)
    except Exception:  # noqa: BLE001
        pass
    return None


def build_report_data(scan_id: int, *, include_assets: bool = True, include_diff: bool = True) -> dict[str, Any]:
    """Kumpulkan data laporan untuk satu scan. Raise ValueError bila scan tidak ada."""
    scan = db.query_one("SELECT * FROM scans WHERE id = ?", (int(scan_id),))
    if not scan:
        raise ValueError(f"scan #{scan_id} tidak ditemukan")
    findings = [_clean_finding(f) for f in list_findings(scan_id=int(scan_id), limit=5000)]
    findings.sort(key=lambda f: (-severity_rank(f["severity"]), -int(f.get("id") or 0)))
    assets = _scan_assets(int(scan_id)) if include_assets else []
    counts = _severity_stats(findings)
    module_counts: dict[str, dict[str, int]] = {}
    for f in findings:
        mod = f["module"] or "core"
        bucket = module_counts.setdefault(mod, {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        bucket["total"] += 1
        bucket[f["severity"]] = bucket.get(f["severity"], 0) + 1
    confidence_counts: dict[str, int] = {"high": 0, "medium": 0, "low": 0}
    for f in findings:
        c = f["confidence"] if f["confidence"] in confidence_counts else "medium"
        confidence_counts[c] += 1
    options = _safe_json_load(scan.get("options_json"), {})
    if not isinstance(options, dict):
        options = {}
    diff_data = None
    if include_diff:
        diff_data = _live_previous_diff(scan) or _find_related_diff(scan)
        if diff_data:
            diff_data = _clean_diff(diff_data)
    generated = db.utcnow()
    meta = {
        "brand": BRAND,
        "tagline": TAGLINE,
        "brand_line": BRAND_LINE,
        "title": f"Laporan Scan #{scan['id']} — {scan.get('target') or scan.get('engagement') or '-'}",
        "generated_at": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generated_at_local": generated.strftime("%Y-%m-%d %H:%M UTC"),
        "scan": {
            "id": scan.get("id"),
            "profile": scan.get("profile"),
            "target": redact_text(str(scan.get("target") or ""), 500),
            "engagement": redact_text(str(scan.get("engagement") or ""), 300),
            "status": scan.get("status"),
            "created_at": scan.get("created_at"),
            "started_at": scan.get("started_at"),
            "finished_at": scan.get("finished_at"),
            "error": redact_text(str(scan.get("error") or ""), 1000),
        },
        "options_summary": _options_summary(options),
    }
    return {
        "meta": meta,
        "summary": {
            "total_findings": len(findings),
            "by_severity": counts,
            "by_confidence": confidence_counts,
            "by_module": module_counts,
            "risk_score": _risk_score(counts),
            "total_assets": len(assets),
            "assets_by_kind": _asset_stats(assets),
        },
        "findings": findings,
        "assets": assets,
        "diff": diff_data,
    }


def _options_summary(options: dict[str, Any]) -> dict[str, Any]:
    """Hanya opsi non-rahasia yang layak tampil di laporan."""
    allowed = ("profile", "scope", "auth_profile", "allow_intrusive", "time_based", "include_assets", "source")
    out: dict[str, Any] = {}
    for k in allowed:
        if k in options and options[k] not in (None, "", [], {}):
            v = options[k]
            out[k] = redact_text(v, 200) if isinstance(v, str) else v
    if options.get("auth_profile"):
        out["authenticated"] = True
    return out


def _clean_diff(diff_data: dict[str, Any]) -> dict[str, Any]:
    out = dict(diff_data)
    changes = []
    for c in diff_data.get("changes") or []:
        item = dict(c)
        item["message"] = redact_text(str(item.get("message") or ""), 500)
        item["asset_key"] = redact_text(str(item.get("asset_key") or ""), 500)
        changes.append(item)
    out["changes"] = changes
    return out


# ---------------------------------------------------------------------------
# Rendering helpers
# ---------------------------------------------------------------------------
def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _fmt_cvss(value: Any) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return "—"


def _md_escape(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ")


def _md_fence(text: str, lang: str = "") -> str:
    """Code fence aman meski evidence memuat backtick."""
    body = str(text or "")
    longest = max((len(m) for m in re.findall(r"`+", body)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{body}\n{fence}"


def _report_css() -> str:
    return """
:root{
  --ink:#17130f; --ink-soft:#423a32; --muted:#756a5e; --paper:#f5efe3; --card:#fffdf8;
  --line:#d9cdb9; --accent:#d9481f; --accent-soft:#f6d9cc; --gold:#b9862f; --green:#2f6b4f;
  --critical:#9f1722; --high:#d9481f; --medium:#b06d12; --low:#37658a; --info:#6b6357;
  --mono:"JetBrains Mono","SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace;
  --serif:"Iowan Old Style","Palatino Linotype",Palatino,Georgia,"Times New Roman",serif;
  --sans:"Avenir Next","Segoe UI",system-ui,-apple-system,Roboto,Helvetica,Arial,sans-serif;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--sans);font-size:15px;line-height:1.6;
  background-image:radial-gradient(rgba(23,19,15,.035) 1px,transparent 1px);background-size:18px 18px}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:1060px;margin:0 auto;padding:28px 22px 60px}
.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;border-bottom:2px solid var(--ink);padding-bottom:14px;margin-bottom:28px}
.brand{display:flex;align-items:center;gap:12px;font-family:var(--serif);font-weight:700;font-size:22px;letter-spacing:.2px}
.brand svg{width:34px;height:34px;flex:none}
.brand small{display:block;font-family:var(--mono);font-weight:500;font-size:10px;letter-spacing:1.6px;text-transform:uppercase;color:var(--muted)}
.doc-meta{font-family:var(--mono);font-size:11px;letter-spacing:1px;text-transform:uppercase;color:var(--muted);text-align:right}
.hero{display:grid;grid-template-columns:1.4fr .9fr;gap:26px;align-items:end;margin-bottom:26px}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:2px;text-transform:uppercase;color:var(--accent);margin:0 0 8px}
h1{font-family:var(--serif);font-size:clamp(30px,5vw,50px);line-height:1.03;margin:0 0 12px;letter-spacing:-.5px;overflow-wrap:anywhere}
h1 .thin{font-style:italic;font-weight:400;color:var(--ink-soft)}
.subtitle{color:var(--ink-soft);font-size:16px;max-width:62ch;margin:0}
.score-card{background:var(--ink);color:var(--paper);border-radius:2px;padding:20px 22px;position:relative;overflow:hidden}
.score-card:after{content:"";position:absolute;right:-40px;top:-40px;width:150px;height:150px;border-radius:50%;border:22px solid rgba(217,72,31,.35)}
.score-label{font-family:var(--mono);font-size:10px;letter-spacing:2px;text-transform:uppercase;opacity:.7}
.score-value{font-family:var(--serif);font-size:54px;line-height:1;margin:6px 0 4px;position:relative;z-index:1}
.score-value small{font-size:18px;opacity:.65}
.score-note{font-size:12px;opacity:.75;position:relative;z-index:1}
.bar{height:8px;background:#3a332b;margin-top:12px;position:relative;z-index:1;border-radius:99px;overflow:hidden}
.bar span{display:block;height:100%;background:var(--accent);border-radius:99px}
.section{margin:38px 0 0}
.section-head{display:flex;align-items:baseline;gap:14px;margin-bottom:14px;border-bottom:1px solid var(--line);padding-bottom:8px}
.section-num{font-family:var(--mono);font-size:11px;color:var(--accent);letter-spacing:1px}
h2{font-family:var(--serif);font-size:26px;margin:0;letter-spacing:-.2px}
.section-note{font-size:13px;color:var(--muted);margin:0 0 16px}
.sev-grid{display:grid;grid-template-columns:repeat(5,1fr);gap:10px}
.sev-tile{background:var(--card);border:1px solid var(--line);border-top:4px solid var(--sev);padding:12px 13px 10px;border-radius:2px}
.sev-tile .n{font-family:var(--serif);font-size:32px;line-height:1}
.sev-tile .l{font-family:var(--mono);font-size:10px;letter-spacing:1.5px;text-transform:uppercase;color:var(--muted);margin-top:4px}
.sev-critical{--sev:var(--critical)}.sev-high{--sev:var(--high)}.sev-medium{--sev:var(--medium)}.sev-low{--sev:var(--low)}.sev-info{--sev:var(--info)}
.meta-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:var(--line);border:1px solid var(--line);margin-top:18px}
.meta-cell{background:var(--card);padding:11px 13px}
.meta-cell .k{font-family:var(--mono);font-size:9.5px;letter-spacing:1.4px;text-transform:uppercase;color:var(--muted)}
.meta-cell .v{font-size:13.5px;font-weight:600;overflow-wrap:anywhere;margin-top:2px}
.chips{display:flex;flex-wrap:wrap;gap:7px;margin:14px 0 0}
.chip{font-family:var(--mono);font-size:11px;background:var(--card);border:1px solid var(--line);padding:4px 9px;border-radius:99px;color:var(--ink-soft)}
.chip b{color:var(--ink)}
.finding{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--sev);margin:14px 0;border-radius:2px;break-inside:avoid}
.finding-top{display:flex;gap:12px;align-items:flex-start;padding:15px 18px 10px}
.fid{font-family:var(--mono);font-size:11px;color:var(--muted);padding-top:4px;flex:none}
.finding h3{font-family:var(--serif);font-size:20px;line-height:1.25;margin:0;flex:1;overflow-wrap:anywhere}
.badges{display:flex;flex-wrap:wrap;gap:6px;padding:0 18px 12px 52px}
.badge{font-family:var(--mono);font-size:10px;letter-spacing:.8px;text-transform:uppercase;padding:3px 8px;border:1px solid var(--line);border-radius:2px;background:var(--paper);color:var(--ink-soft)}
.badge.sev{background:var(--sev);border-color:var(--sev);color:#fff;font-weight:700}
.badge.cvss{background:var(--ink);border-color:var(--ink);color:var(--paper)}
.finding-body{padding:0 18px 16px 52px}
.kv{font-size:13px;color:var(--ink-soft);margin:0 0 10px;overflow-wrap:anywhere}
.kv b{font-family:var(--mono);font-size:10px;letter-spacing:1.2px;text-transform:uppercase;color:var(--muted);display:inline-block;min-width:86px;font-weight:600}
pre.evidence{background:#1b1713;color:#f1e8d8;padding:13px 15px;border-radius:2px;font-family:var(--mono);font-size:12px;line-height:1.55;white-space:pre-wrap;overflow-wrap:anywhere;max-height:420px;overflow:auto;margin:6px 0 12px;border-left:3px solid var(--sev)}
.remediation{background:#f0f5ef;border:1px solid #c9d9cd;padding:10px 13px;border-radius:2px;font-size:13.5px;margin:6px 0 0;white-space:pre-wrap}
.remediation b{color:var(--green);font-family:var(--mono);font-size:10px;letter-spacing:1.2px;text-transform:uppercase;display:block;margin-bottom:2px}
.empty{background:var(--card);border:1px dashed var(--line);padding:22px;text-align:center;color:var(--muted);font-size:14px}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);font-size:13px}
th{font-family:var(--mono);font-size:10px;letter-spacing:1.2px;text-transform:uppercase;text-align:left;color:var(--muted);padding:9px 11px;border-bottom:2px solid var(--ink);background:#f9f4ea}
td{padding:8px 11px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
tr:last-child td{border-bottom:0}
td.mono,th.mono{font-family:var(--mono);font-size:11.5px}
.sev-dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--sev);margin-right:6px}
.table-wrap{overflow-x:auto}
.change{display:grid;grid-template-columns:86px 1fr;gap:10px;background:var(--card);border:1px solid var(--line);border-left:4px solid var(--sev);padding:9px 12px;margin:7px 0;font-size:13px}
.change .sevtag{font-family:var(--mono);font-size:10px;letter-spacing:1px;text-transform:uppercase;color:var(--sev);font-weight:700;padding-top:2px}
.two-col{display:grid;grid-template-columns:1fr 1fr;gap:18px}
.note{font-size:12.5px;color:var(--muted);margin-top:8px}
footer{margin-top:46px;border-top:2px solid var(--ink);padding-top:14px;display:flex;justify-content:space-between;gap:16px;flex-wrap:wrap;font-family:var(--mono);font-size:10.5px;letter-spacing:1px;text-transform:uppercase;color:var(--muted)}
.toc{display:flex;flex-wrap:wrap;gap:8px;margin-top:18px}
.toc a{font-family:var(--mono);font-size:11px;border:1px solid var(--line);background:var(--card);padding:5px 10px;color:var(--ink-soft);border-radius:2px}
.toc a:hover{border-color:var(--accent);color:var(--accent)}
@media(max-width:760px){
  .hero{grid-template-columns:1fr}.meta-grid{grid-template-columns:1fr 1fr}
  .sev-grid{grid-template-columns:repeat(3,1fr)}.two-col{grid-template-columns:1fr}
  .finding-top{flex-wrap:wrap}.badges,.finding-body{padding-left:18px}
  .topbar{flex-direction:column;align-items:flex-start}.doc-meta{text-align:left}
  .change{grid-template-columns:1fr}
}
@media print{
  body{background:#fff;background-image:none;font-size:12px}.wrap{max-width:none;padding:0}
  .toc{display:none}.finding{break-inside:avoid}pre.evidence{max-height:none}
}
"""


def _brand_svg() -> str:
    return (
        '<svg viewBox="0 0 48 48" role="img" aria-label="Goods Eye">'
        '<rect x="2" y="2" width="44" height="44" rx="10" fill="#17130f"/>'
        '<path d="M7 24c4.5-8.5 10.3-12.7 17-12.7S36.5 15.5 41 24c-4.5 8.5-10.3 12.7-17 12.7S11.5 32.5 7 24Z" fill="none" stroke="#f5efe3" stroke-width="2.4"/>'
        '<circle cx="24" cy="24" r="6.4" fill="#d9481f"/>'
        '<circle cx="26.2" cy="21.8" r="1.9" fill="#f5efe3"/>'
        '</svg>'
    )


def _severity_tiles(counts: dict[str, int]) -> str:
    tiles = []
    for sev in SEV_ORDER:
        tiles.append(
            f'<div class="sev-tile sev-{sev}"><div class="n">{int(counts.get(sev, 0))}</div>'
            f'<div class="l">{_e(_SEV_LABEL.get(sev, sev))}</div></div>'
        )
    return '<div class="sev-grid">' + "".join(tiles) + "</div>"


def _render_finding_html(f: dict[str, Any]) -> str:
    sev = f["severity"]
    badges = [f'<span class="badge sev sev-{sev}">{_e(sev)}</span>']
    if f.get("confidence"):
        badges.append(f'<span class="badge">confidence: {_e(f["confidence"])}</span>')
    if f.get("cwe"):
        badges.append(f'<span class="badge">{_e(f["cwe"])}</span>')
    if f.get("cvss") is not None:
        badges.append(f'<span class="badge cvss">CVSS {_e(_fmt_cvss(f["cvss"]))}</span>')
    evidence = f.get("evidence") or ""
    evidence_html = f'<pre class="evidence">{_e(evidence)}</pre>' if evidence else ""
    remediation = f.get("remediation") or ""
    remediation_html = (f'<div class="remediation"><b>Remediasi</b>{_e(remediation)}</div>' if remediation else "")
    return (
        f'<article class="finding sev-{sev}" id="finding-{_e(f.get("id") or "")}">'
        f'<div class="finding-top"><span class="fid">#{_e(f.get("id") or "–")}</span>'
        f'<h3>{_e(f["name"])}</h3></div>'
        f'<div class="badges">{"".join(badges)}</div>'
        f'<div class="finding-body">'
        f'<p class="kv"><b>Target</b> {_e(f.get("target") or "—")}</p>'
        f'<p class="kv"><b>Modul</b> {_e(f.get("module") or "—")}</p>'
        f'{evidence_html}{remediation_html}</div></article>'
    )


def _render_diff_html(diff_data: dict[str, Any] | None) -> str:
    if not diff_data:
        return ""
    changes = diff_data.get("changes") or []
    rows = []
    for c in changes:
        sev = c.get("severity") if c.get("severity") in SEVERITIES else "info"
        rows.append(
            f'<div class="change sev-{sev}"><div class="sevtag">{_e(_SEV_LABEL.get(sev, sev))}</div>'
            f'<div><strong>{_e(c.get("message") or c.get("asset_key") or "")}</strong>'
            f'<div class="note"><code>{_e(c.get("change_type") or "")}</code> · {_e(c.get("asset_key") or "")}</div></div></div>'
        )
    summary = diff_data.get("summary") or {}
    chips = "".join(f'<span class="chip"><b>{_e(k)}</b> {_e(v)}</span>' for k, v in summary.items())
    body = "".join(rows) if rows else '<div class="empty">Tidak ada perubahan aset dibanding snapshot sebelumnya.</div>'
    return (
        '<section class="section" id="diff"><div class="section-head"><span class="section-num">04</span>'
        '<h2>Perubahan Aset (Diff)</h2></div>'
        f'<p class="section-note">Perbandingan scan #{_e(diff_data.get("from_scan"))} → #{_e(diff_data.get("to_scan"))} · engagement '
        f'<strong>{_e(diff_data.get("engagement") or "—")}</strong> · {_e(diff_data.get("total_old", 0))} → {_e(diff_data.get("total_new", 0))} aset.</p>'
        f'<div class="chips">{chips}</div><div style="margin-top:12px">{body}</div></section>'
    )


def _render_assets_html(data: dict[str, Any]) -> str:
    assets = data.get("assets") or []
    if not assets:
        return ""
    counts = data["summary"].get("assets_by_kind") or {}
    chips = "".join(f'<span class="chip"><b>{_e(k)}</b> {_e(v)}</span>' for k, v in counts.items())
    rows = []
    for a in assets[:1500]:
        meta = a.get("meta") or {}
        extra = ""
        if isinstance(meta, dict) and meta:
            bits = [f"{k}={v}" for k, v in list(meta.items())[:4] if v not in (None, "", [], {})]
            extra = ", ".join(bits)[:300]
        rows.append(
            f'<tr><td class="mono">{_e(a.get("kind"))}</td><td class="mono">{_e(a.get("value"))}</td><td>{_e(extra)}</td></tr>'
        )
    more = ""
    if len(assets) > 1500:
        more = f'<p class="note">Menampilkan 1.500 dari {len(assets)} aset.</p>'
    return (
        '<section class="section" id="assets"><div class="section-head"><span class="section-num">03</span>'
        '<h2>Aset Terdeteksi</h2></div>'
        f'<div class="chips" style="margin-bottom:12px">{chips}</div>'
        '<div class="table-wrap"><table><thead><tr><th>Jenis</th><th>Nilai</th><th>Metadata</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>{more}</section>'
    )


def render_html(data: dict[str, Any]) -> str:
    meta = data["meta"]
    scan = meta["scan"]
    summary = data["summary"]
    findings = data.get("findings") or []
    counts = summary["by_severity"]
    score = int(summary.get("risk_score") or 0)
    findings_html = "".join(_render_finding_html(f) for f in findings)
    if not findings_html:
        findings_html = '<div class="empty">Belum ada temuan pada scan ini.</div>'

    modules = summary.get("by_module") or {}
    module_rows = []
    for mod, c in sorted(modules.items(), key=lambda kv: (-kv[1].get("total", 0), kv[0])):
        module_rows.append(
            f'<tr><td class="mono">{_e(mod)}</td><td>{_e(c.get("total", 0))}</td>'
            f'<td>{_e(c.get("critical", 0) + c.get("high", 0))}</td>'
            f'<td>{_e(c.get("medium", 0))}</td><td>{_e(c.get("low", 0) + c.get("info", 0))}</td></tr>'
        )
    conf = summary.get("by_confidence") or {}
    chips = [
        f'<span class="chip"><b>{_e(k)}</b> {_e(v)}</span>' for k, v in (meta.get("options_summary") or {}).items()
    ]
    chips.append(f'<span class="chip"><b>confidence</b> high {_e(conf.get("high", 0))} · medium {_e(conf.get("medium", 0))} · low {_e(conf.get("low", 0))}</span>')
    chips.append(f'<span class="chip"><b>aset</b> {_e(summary.get("total_assets", 0))}</span>')
    module_html = (
        '<section class="section" id="modules"><div class="section-head"><span class="section-num">02</span>'
        '<h2>Sebaran Modul</h2></div><div class="table-wrap"><table><thead><tr><th>Modul</th><th>Total</th>'
        '<th>Critical/High</th><th>Medium</th><th>Low/Info</th></tr></thead>'
        f'<tbody>{"".join(module_rows)}</tbody></table></div></section>'
    ) if module_rows else ""
    diff_html = _render_diff_html(data.get("diff"))
    assets_html = _render_assets_html(data)

    title = meta.get("title") or BRAND
    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="Goods Eye v2">
<title>{_e(title)} · {_e(BRAND_LINE)}</title>
<style>{_report_css()}</style>
</head>
<body>
<div class="wrap">
  <header class="topbar">
    <div class="brand">{_brand_svg()}<div>{_e(BRAND)}<small>{_e(TAGLINE)}</small></div></div>
    <div class="doc-meta">Security Assessment Report<br>Scan #{_e(scan.get("id"))} · {_e(scan.get("profile") or "—")}</div>
  </header>

  <section class="hero">
    <div>
      <p class="eyebrow">Laporan Keamanan · {_e(meta.get("generated_at_local"))}</p>
      <h1>{_e(scan.get("profile") or "scan")} <span class="thin">terhadap</span><br>{_e(scan.get("target") or scan.get("engagement") or "—")}</h1>
      <p class="subtitle">Ringkasan temuan, bukti teredaksi, aset yang terdeteksi, dan perubahan dibanding pemindaian sebelumnya. Seluruh bukti sensitif telah disamarkan.</p>
      <nav class="toc">
        <a href="#summary">Ringkasan</a><a href="#findings">Temuan ({len(findings)})</a>
        {('<a href="#assets">Aset</a>' if assets_html else '')}{('<a href="#diff">Diff</a>' if diff_html else '')}
      </nav>
    </div>
    <div class="score-card">
      <div class="score-label">Risk Score</div>
      <div class="score-value">{score}<small>/100</small></div>
      <div class="score-note">{_e(summary.get("total_findings", 0))} temuan · {_e(counts.get("critical", 0))} critical · {_e(counts.get("high", 0))} high</div>
      <div class="bar"><span style="width:{score}%"></span></div>
    </div>
  </section>

  <section class="section" id="summary">
    <div class="section-head"><span class="section-num">01</span><h2>Ringkasan Eksekutif</h2></div>
    {_severity_tiles(counts)}
    <div class="meta-grid">
      <div class="meta-cell"><div class="k">Scan ID</div><div class="v">#{_e(scan.get("id"))}</div></div>
      <div class="meta-cell"><div class="k">Profile</div><div class="v">{_e(scan.get("profile") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Status</div><div class="v">{_e(scan.get("status") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Engagement</div><div class="v">{_e(scan.get("engagement") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Target</div><div class="v">{_e(scan.get("target") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Mulai</div><div class="v">{_e(scan.get("started_at") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Selesai</div><div class="v">{_e(scan.get("finished_at") or "—")}</div></div>
      <div class="meta-cell"><div class="k">Aset</div><div class="v">{_e(summary.get("total_assets", 0))}</div></div>
    </div>
    <div class="chips">{"".join(chips)}</div>
    {('<p class="note"><strong>Catatan:</strong> ' + _e(scan.get("error")) + '</p>') if scan.get("error") else ''}
  </section>

  {module_html}

  <section class="section" id="findings">
    <div class="section-head"><span class="section-num">{"03" if not assets_html else "03"}</span><h2>Temuan Detail</h2></div>
    <p class="section-note">Diurutkan berdasarkan severity. Evidence dapat memuat request/response yang sudah diredaksi.</p>
    {findings_html}
  </section>

  {assets_html}
  {diff_html}

  <footer>
    <span>{_e(BRAND_LINE)}</span>
    <span>Dibuat {_e(meta.get("generated_at"))} · Rahasiakan dokumen ini</span>
  </footer>
</div>
</body>
</html>
"""


def render_markdown(data: dict[str, Any]) -> str:
    meta = data["meta"]
    scan = meta["scan"]
    summary = data["summary"]
    counts = summary["by_severity"]
    lines: list[str] = []
    lines.append(f"# {meta.get('title') or BRAND}")
    lines.append("")
    lines.append(f"**{BRAND_LINE}** · Security Assessment Report")
    lines.append("")
    lines.append(f"- **Scan ID:** #{scan.get('id')} · **Profile:** `{scan.get('profile')}` · **Status:** `{scan.get('status')}`")
    lines.append(f"- **Target:** `{scan.get('target')}` · **Engagement:** `{scan.get('engagement') or '—'}`")
    lines.append(f"- **Waktu:** mulai `{scan.get('started_at') or '—'}` · selesai `{scan.get('finished_at') or '—'}`")
    lines.append(f"- **Dibuat:** {meta.get('generated_at')} · **Risk score:** {summary.get('risk_score')}/100")
    lines.append("")
    lines.append("## 1. Ringkasan Eksekutif")
    lines.append("")
    lines.append("| Severity | Jumlah |")
    lines.append("|---|---:|")
    for sev in SEV_ORDER:
        lines.append(f"| {_SEV_LABEL.get(sev, sev)} | {counts.get(sev, 0)} |")
    lines.append(f"| **Total** | **{summary.get('total_findings', 0)}** |")
    lines.append("")
    conf = summary.get("by_confidence") or {}
    lines.append(f"Confidence: high {conf.get('high', 0)} · medium {conf.get('medium', 0)} · low {conf.get('low', 0)}. "
                 f"Aset terdeteksi: {summary.get('total_assets', 0)}.")
    if scan.get("error"):
        lines.append("")
        lines.append(f"> **Catatan:** {scan.get('error')}")
    lines.append("")

    modules = summary.get("by_module") or {}
    if modules:
        lines.append("### Sebaran Modul")
        lines.append("")
        lines.append("| Modul | Total | Critical/High | Medium | Low/Info |")
        lines.append("|---|---:|---:|---:|---:|")
        for mod, c in sorted(modules.items(), key=lambda kv: (-kv[1].get("total", 0), kv[0])):
            lines.append(
                f"| `{_md_escape(mod)}` | {c.get('total', 0)} | {c.get('critical', 0) + c.get('high', 0)} | "
                f"{c.get('medium', 0)} | {c.get('low', 0) + c.get('info', 0)} |"
            )
        lines.append("")

    lines.append("## 2. Temuan Detail")
    lines.append("")
    findings = data.get("findings") or []
    if not findings:
        lines.append("_Belum ada temuan pada scan ini._")
        lines.append("")
    for idx, f in enumerate(findings, 1):
        lines.append(f"### 2.{idx} [{str(f['severity']).upper()}] {f['name']}")
        lines.append("")
        bits = [f"**Modul:** `{f.get('module') or '—'}`", f"**Target:** `{f.get('target') or '—'}`",
                f"**Confidence:** {f.get('confidence') or '—'}"]
        if f.get("cwe"):
            bits.append(f"**CWE:** {f['cwe']}")
        if f.get("cvss") is not None:
            bits.append(f"**CVSS:** {_fmt_cvss(f['cvss'])}")
        lines.append(" · ".join(bits))
        lines.append("")
        if f.get("evidence"):
            lines.append("**Evidence (teredaksi):**")
            lines.append("")
            lines.append(_md_fence(f["evidence"], "text"))
            lines.append("")
        if f.get("remediation"):
            lines.append(f"**Remediasi:** {f['remediation']}")
            lines.append("")

    assets = data.get("assets") or []
    if assets:
        lines.append("## 3. Aset Terdeteksi")
        lines.append("")
        kind_bits = ", ".join(f"{k}={v}" for k, v in (summary.get("assets_by_kind") or {}).items())
        lines.append(f"Total {len(assets)} aset ({kind_bits}).")
        lines.append("")
        lines.append("| Jenis | Nilai | Metadata |")
        lines.append("|---|---|---|")
        for a in assets[:1500]:
            meta_bits = a.get("meta") or {}
            extra = ", ".join(f"{k}={v}" for k, v in list(meta_bits.items())[:4] if v not in (None, "", [], {})) if isinstance(meta_bits, dict) else ""
            lines.append(f"| `{_md_escape(a.get('kind'))}` | `{_md_escape(a.get('value'))}` | {_md_escape(extra[:300])} |")
        if len(assets) > 1500:
            lines.append("")
            lines.append(f"_Menampilkan 1.500 dari {len(assets)} aset._")
        lines.append("")

    diff_data = data.get("diff")
    if diff_data:
        lines.append("## 4. Perubahan Aset (Diff)")
        lines.append("")
        lines.append(f"Perbandingan scan #{diff_data.get('from_scan')} → #{diff_data.get('to_scan')} "
                     f"({diff_data.get('total_old', 0)} → {diff_data.get('total_new', 0)} aset).")
        lines.append("")
        changes = diff_data.get("changes") or []
        if not changes:
            lines.append("_Tidak ada perubahan aset dibanding snapshot sebelumnya._")
        else:
            lines.append("| Severity | Perubahan | Tipe | Asset key |")
            lines.append("|---|---|---|---|")
            for c in changes:
                lines.append(
                    f"| {str(c.get('severity', 'info')).upper()} | {_md_escape(c.get('message') or '')} | "
                    f"`{_md_escape(c.get('change_type') or '')}` | `{_md_escape(c.get('asset_key') or '')}` |"
                )
        lines.append("")

    lines.append("---")
    lines.append("")
    lines.append(f"*{BRAND_LINE} — rahasiakan dokumen ini.*")
    lines.append("")
    return "\n".join(lines)


def render_json(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, default=str)


# ---------------------------------------------------------------------------
# Penulisan file
# ---------------------------------------------------------------------------
def _norm_fmt(fmt: str) -> str:
    f = (fmt or "html").strip().lower()
    if f == "markdown":
        f = "md"
    if f not in ("html", "md", "json"):
        raise ValueError(f"format laporan tidak dikenal: {fmt!r} (pilih: html, json, md)")
    return f


def _write_report(prefix: str, fmt: str, content: str, *, out_dir: str | Path | None = None) -> dict[str, Any]:
    base = Path(out_dir) if out_dir else config.reports_dir()
    base.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    ext = fmt
    filename = f"{prefix}-{stamp}.{ext}"
    path = base / filename
    counter = 1
    while path.exists():
        filename = f"{prefix}-{stamp}-{counter}.{ext}"
        path = base / filename
        counter += 1
    path.write_text(content, encoding="utf-8")
    # batasi jumlah file laporan agar direktori tidak membengkak
    try:
        files = sorted(base.glob(f"{prefix}-*.{ext}"), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in files[60:]:
            old.unlink(missing_ok=True)
    except OSError:
        pass
    try:
        rel = str(path.resolve().relative_to(config.data_dir().resolve())).replace("\\", "/")
    except ValueError:
        rel = f"reports/{filename}"
    return {
        "filename": filename,
        "path": str(path),
        "size": len(content.encode("utf-8")),
        "url": f"/api/reports/file/{quote(filename)}",
        "download_path": rel,
    }


def generate_report(
    scan_id: int,
    fmt: str = "html",
    *,
    include_assets: bool = True,
    include_diff: bool = True,
    save: bool = True,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Bangkitkan laporan scan. Return metadata + konten (opsional disimpan ke reports dir)."""
    fmt = _norm_fmt(fmt)
    data = build_report_data(int(scan_id), include_assets=include_assets, include_diff=include_diff)
    if fmt == "html":
        content = render_html(data)
        mime = "text/html"
    elif fmt == "md":
        content = render_markdown(data)
        mime = "text/markdown"
    else:
        content = render_json(data)
        mime = "application/json"
    info: dict[str, Any] = {
        "scan_id": int(scan_id),
        "format": fmt,
        "mime": mime,
        "generated_at": data["meta"]["generated_at"],
        "title": data["meta"]["title"],
        "findings": len(data.get("findings") or []),
        "assets": len(data.get("assets") or []),
        "content": content,
    }
    if save:
        info.update(_write_report(f"report-scan-{int(scan_id)}", fmt, content, out_dir=out_dir))
    return info


def generate_diff_report(
    engagement: str | None,
    from_scan: int,
    to_scan: int,
    fmt: str = "html",
    *,
    diff_result: dict[str, Any] | None = None,
    save: bool = True,
    out_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Laporan diff aset antara dua scan (HTML/MD/JSON)."""
    fmt = _norm_fmt(fmt)
    diff_data = _clean_diff(diff_result) if diff_result else _clean_diff(diff_mod.diff_scans(int(from_scan), int(to_scan), engagement=engagement, save=False))
    generated = db.utcnow()
    data = {
        "meta": {
            "brand": BRAND, "tagline": TAGLINE, "brand_line": BRAND_LINE,
            "title": f"Laporan Diff Aset: scan #{from_scan} → #{to_scan}",
            "generated_at": generated.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "generated_at_local": generated.strftime("%Y-%m-%d %H:%M UTC"),
            "report_type": "diff",
            "scan": {
                "id": f"{from_scan} → {to_scan}", "profile": "asset-diff",
                "target": diff_data.get("engagement") or engagement or "—",
                "engagement": diff_data.get("engagement") or engagement or "",
                "status": "diff", "started_at": "", "finished_at": "",
                "error": "",
            },
            "options_summary": {},
        },
        "summary": {
            "total_findings": 0,
            "by_severity": _diff_severity_counts(diff_data.get("changes") or []),
            "by_confidence": {"high": 0, "medium": 0, "low": 0},
            "by_module": {},
            "risk_score": 0,
            "total_assets": int(diff_data.get("total_new") or 0),
            "assets_by_kind": {},
            "total_changes": len(diff_data.get("changes") or []),
        },
        "findings": [],
        "assets": [],
        "diff": diff_data,
    }
    if fmt == "html":
        content = _render_diff_only_html(data)
        mime = "text/html"
    elif fmt == "md":
        content = _render_diff_only_markdown(data)
        mime = "text/markdown"
    else:
        content = render_json(data)
        mime = "application/json"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", str(diff_data.get("engagement") or engagement or "engagement")).strip("-")[:60] or "engagement"
    info: dict[str, Any] = {
        "engagement": diff_data.get("engagement") or engagement or "",
        "from_scan": int(from_scan), "to_scan": int(to_scan),
        "format": fmt, "mime": mime,
        "generated_at": data["meta"]["generated_at"],
        "title": data["meta"]["title"],
        "changes": len(diff_data.get("changes") or []),
        "content": content,
    }
    if save:
        info.update(_write_report(f"diff-{slug}-{int(from_scan)}-{int(to_scan)}", fmt, content, out_dir=out_dir))
    return info


def _diff_severity_counts(changes: list[dict[str, Any]]) -> dict[str, int]:
    counts = {s: 0 for s in reversed(SEVERITIES)}
    for c in changes:
        sev = normalize_severity(c.get("severity"))
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _render_diff_only_html(data: dict[str, Any]) -> str:
    meta = data["meta"]
    scan = meta["scan"]
    summary = data["summary"]
    counts = summary["by_severity"]
    diff_data = data["diff"]
    changes = diff_data.get("changes") or []
    rows = []
    for c in changes:
        sev = normalize_severity(c.get("severity"))
        old_new = ""
        if c.get("detail"):
            old_new = _e(json.dumps(c["detail"], ensure_ascii=False, default=str)[:600])
        rows.append(
            f'<tr><td class="mono"><span class="sev-dot sev-{sev}"></span>{_e(sev.upper())}</td>'
            f'<td><strong>{_e(c.get("message") or "")}</strong><div class="note"><code>{_e(c.get("change_type") or "")}</code></div></td>'
            f'<td class="mono">{_e(c.get("asset_key") or "")}</td><td class="mono">{old_new}</td></tr>'
        )
    table = (
        '<div class="table-wrap"><table><thead><tr><th>Severity</th><th>Perubahan</th><th>Asset key</th><th>Detail</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table></div>'
    ) if rows else '<div class="empty">Tidak ada perubahan aset pada rentang scan ini.</div>'
    return f"""<!DOCTYPE html>
<html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_e(meta.get("title"))} · {_e(BRAND_LINE)}</title><style>{_report_css()}</style></head>
<body><div class="wrap">
<header class="topbar"><div class="brand">{_brand_svg()}<div>{_e(BRAND)}<small>{_e(TAGLINE)}</small></div></div>
<div class="doc-meta">Asset Diff Report<br>Scan #{_e(diff_data.get("from_scan"))} → #{_e(diff_data.get("to_scan"))}</div></header>
<section class="hero"><div><p class="eyebrow">Laporan Monitoring Aset · {_e(meta.get("generated_at_local"))}</p>
<h1>Perubahan aset <span class="thin">pada</span><br>{_e(scan.get("engagement") or scan.get("target") or "—")}</h1>
<p class="subtitle">Perbandingan snapshot scan #{_e(diff_data.get("from_scan"))} (lama) dengan #{_e(diff_data.get("to_scan"))} (baru).
{_e(diff_data.get("total_old", 0))} aset lama → {_e(diff_data.get("total_new", 0))} aset baru.</p></div>
<div class="score-card"><div class="score-label">Total Perubahan</div><div class="score-value">{len(changes)}</div>
<div class="score-note">{_e(counts.get("high", 0))} high · {_e(counts.get("medium", 0))} medium · {_e(counts.get("low", 0) + counts.get("info", 0))} low/info</div></div></section>
<section class="section"><div class="section-head"><span class="section-num">01</span><h2>Ringkasan Perubahan</h2></div>
{_severity_tiles(counts)}</section>
<section class="section"><div class="section-head"><span class="section-num">02</span><h2>Daftar Perubahan</h2></div>{table}</section>
<footer><span>{_e(BRAND_LINE)}</span><span>Dibuat {_e(meta.get("generated_at"))} · Rahasiakan dokumen ini</span></footer>
</div></body></html>"""


def _render_diff_only_markdown(data: dict[str, Any]) -> str:
    meta = data["meta"]
    diff_data = data["diff"]
    changes = diff_data.get("changes") or []
    lines = [
        f"# {meta.get('title')}",
        "",
        f"**{BRAND_LINE}** · Asset Diff Report",
        "",
        f"- **Engagement:** `{diff_data.get('engagement') or '—'}`",
        f"- **Dari scan:** #{diff_data.get('from_scan')} · **Ke scan:** #{diff_data.get('to_scan')}",
        f"- **Aset:** {diff_data.get('total_old', 0)} → {diff_data.get('total_new', 0)} · **Perubahan:** {len(changes)}",
        f"- **Dibuat:** {meta.get('generated_at')}",
        "",
        "## Perubahan",
        "",
    ]
    if not changes:
        lines.append("_Tidak ada perubahan aset._")
    else:
        lines.append("| Severity | Perubahan | Tipe | Asset key |")
        lines.append("|---|---|---|---|")
        for c in changes:
            lines.append(
                f"| {str(c.get('severity', 'info')).upper()} | {_md_escape(c.get('message') or '')} | "
                f"`{_md_escape(c.get('change_type') or '')}` | `{_md_escape(c.get('asset_key') or '')}` |"
            )
    lines += ["", "---", "", f"*{BRAND_LINE}*", ""]
    return "\n".join(lines)


def list_reports(limit: int = 50) -> list[dict[str, Any]]:
    """Daftar file laporan di direktori reports (terbaru dulu)."""
    base = config.reports_dir()
    if not base.is_dir():
        return []
    items: list[dict[str, Any]] = []
    for p in base.iterdir():
        if not p.is_file() or p.suffix.lower() not in (".html", ".json", ".md"):
            continue
        try:
            st = p.stat()
        except OSError:
            continue
        fmt = p.suffix.lower().lstrip(".")
        items.append({
            "filename": p.name,
            "name": p.name,
            "format": fmt,
            "size": st.st_size,
            "created_at": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "url": f"/api/reports/file/{quote(p.name)}",
        })
    items.sort(key=lambda x: x["created_at"], reverse=True)
    return items[: max(1, int(limit))]


def resolve_report_file(filename: str) -> Path | None:
    """Ambil path laporan yang aman (tolak path traversal)."""
    name = Path(str(filename or "")).name
    if not name or name != str(filename) or name.startswith("."):
        return None
    base = config.reports_dir().resolve()
    path = (base / name).resolve()
    try:
        path.relative_to(base)
    except ValueError:
        return None
    if path.suffix.lower() not in (".html", ".json", ".md") or not path.is_file():
        return None
    return path
