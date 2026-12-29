"""Skema temuan (finding), normalisasi severity, dan penyimpanan ke DB."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable

from .. import db
from .redaction import redact_text

SEVERITIES = ["info", "low", "medium", "high", "critical"]
_SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_SEV_ALIASES = {
    "informational": "info",
    "information": "info",
    "none": "info",
    "unknown": "info",
    "moderate": "medium",
    "med": "medium",
    "warning": "medium",
    "crit": "critical",
    "severe": "high",
}
CONFIDENCES = ["low", "medium", "high"]

CWE_MAP = {
    "xss": "CWE-79",
    "sqli": "CWE-89",
    "ssrf": "CWE-918",
    "lfi": "CWE-22",
    "rce": "CWE-78",
    "csrf": "CWE-352",
    "open_redirect": "CWE-601",
    "cors": "CWE-942",
    "headers": "CWE-693",
    "cookie": "CWE-614",
    "tls": "CWE-326",
    "secret": "CWE-798",
    "exposure": "CWE-538",
    "takeover": "CWE-16",
    "info": "CWE-200",
}


def normalize_severity(value: str | None) -> str:
    if not value:
        return "info"
    sev = str(value).strip().lower()
    sev = _SEV_ALIASES.get(sev, sev)
    return sev if sev in _SEV_RANK else "info"


def normalize_confidence(value: str | None) -> str:
    conf = str(value or "medium").strip().lower()
    return conf if conf in CONFIDENCES else "medium"


def severity_rank(value: str | None) -> int:
    return _SEV_RANK.get(normalize_severity(value), 0)


def severity_at_least(value: str | None, threshold: str | None) -> bool:
    return severity_rank(value) >= severity_rank(threshold or "info")


@dataclass
class Finding:
    target: str
    module: str
    name: str
    severity: str = "info"
    confidence: str = "medium"
    evidence: str = ""
    remediation: str = ""
    cwe: str = ""
    cvss: float | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)
        self.confidence = normalize_confidence(self.confidence)
        self.cwe = self.cwe or ""
        if not self.cwe:
            for key, cwe in CWE_MAP.items():
                if key in (self.module or "").lower() or key in (self.name or "").lower():
                    self.cwe = cwe
                    break
        if isinstance(self.evidence, (dict, list)):
            self.evidence = json.dumps(self.evidence, ensure_ascii=False, default=str, indent=2)
        self.evidence = redact_text(str(self.evidence or ""), 8000)
        self.remediation = redact_text(str(self.remediation or ""), 2000)
        self.target = str(self.target or "")[:500]
        self.name = str(self.name or "Temuan")[:300]
        self.module = str(self.module or "core")[:80]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "module": self.module,
            "name": self.name,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "cvss": self.cvss,
            "meta": self.meta,
        }

    @classmethod
    def from_row(cls, row: dict) -> "Finding":
        return cls(
            target=row.get("target") or "",
            module=row.get("module") or "",
            name=row.get("name") or "",
            severity=row.get("severity") or "info",
            confidence=row.get("confidence") or "medium",
            evidence=row.get("evidence") or "",
            remediation=row.get("remediation") or "",
            cwe=row.get("cwe") or "",
            cvss=row.get("cvss"),
        )


def coerce_finding(item: Finding | dict) -> Finding:
    if isinstance(item, Finding):
        return item
    data = dict(item or {})
    meta = data.pop("meta", {})
    known = {k: v for k, v in data.items() if k in Finding.__dataclass_fields__}
    finding = Finding(**known)
    finding.meta = meta or {}
    return finding


def make_finding(target: str, module: str, name: str, severity: str = "info", **kwargs: Any) -> Finding:
    return Finding(target=target, module=module, name=name, severity=severity, **kwargs)


def save_findings(scan_id: int, findings: Iterable[Finding | dict], conn=None) -> int:
    own = conn is None
    if own:
        conn = db.connect()
    count = 0
    try:
        for raw in findings:
            f = coerce_finding(raw)
            conn.execute(
                "INSERT INTO findings(scan_id, target, module, name, severity, confidence, evidence, remediation, cwe, cvss, created_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    scan_id,
                    f.target,
                    f.module,
                    f.name,
                    f.severity,
                    f.confidence,
                    f.evidence,
                    f.remediation,
                    f.cwe,
                    f.cvss,
                    db.now_iso(),
                ),
            )
            count += 1
        if own:
            conn.commit()
    finally:
        if own:
            conn.close()
    return count


def save_assets(scan_id: int, assets: Iterable[Any], conn=None) -> int:
    """Simpan asset: dict {kind, value, meta?} atau tuple (kind, value[, meta])."""
    own = conn is None
    if own:
        conn = db.connect()
    count = 0
    try:
        for raw in assets:
            if isinstance(raw, dict):
                kind = str(raw.get("kind") or "asset")
                value = str(raw.get("value") or "")[:2000]
                meta = raw.get("meta") or {}
            elif isinstance(raw, (tuple, list)):
                kind = str(raw[0]) if len(raw) > 0 else "asset"
                value = str(raw[1]) if len(raw) > 1 else ""
                meta = raw[2] if len(raw) > 2 and isinstance(raw[2], dict) else {}
            else:
                kind, value, meta = "asset", str(raw), {}
            if not value:
                continue
            conn.execute(
                "INSERT INTO assets(scan_id, kind, value, meta_json, created_at) VALUES(?,?,?,?,?)",
                (scan_id, kind, value[:2000], json.dumps(meta, ensure_ascii=False, default=str), db.now_iso()),
            )
            count += 1
        if own:
            conn.commit()
    finally:
        if own:
            conn.close()
    return count


def list_findings(scan_id: int | None = None, severity: str | None = None, limit: int = 300) -> list[dict]:
    sql = "SELECT * FROM findings"
    clauses: list[str] = []
    params: list[Any] = []
    if scan_id is not None:
        clauses.append("scan_id = ?")
        params.append(scan_id)
    if severity:
        clauses.append("severity = ?")
        params.append(normalize_severity(severity))
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(int(limit))
    rows = db.query(sql, params)
    for row in rows:
        row["severity_rank"] = severity_rank(row.get("severity"))
    rows.sort(key=lambda r: (-r["severity_rank"], -int(r["id"])))
    return rows
