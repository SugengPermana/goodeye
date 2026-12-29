"""Scope allowlist per engagement (domain, wildcard, IP, CIDR, URL).

Engine menolak target di luar scope. Bila tidak ada aturan scope, semua target
ditolak (deny by default).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable
from urllib.parse import urlparse

from .. import db

SCOPE_TYPES = ("domain", "wildcard", "ip", "cidr", "url")
_HOST_RE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")


class ScopeError(PermissionError):
    """Target di luar scope allowlist."""


@dataclass(frozen=True)
class ScopeRule:
    target: str
    type: str
    engagement: str = ""

    def normalized(self) -> "ScopeRule":
        t = self.target.strip().lower()
        kind = self.type.strip().lower()
        if kind == "domain":
            t = t.rstrip(".")
            if t.startswith("http://") or t.startswith("https://"):
                t = (urlparse(t).hostname or "").lower()
        elif kind == "wildcard":
            if t.startswith("http"):
                t = (urlparse(t).hostname or "").lower()
            t = t.rstrip(".")
            if not t.startswith("*."):
                t = "*." + t.lstrip("*.")
        elif kind == "ip":
            t = str(ipaddress.ip_address(t.strip("[]")))
        elif kind == "cidr":
            t = str(ipaddress.ip_network(t, strict=False))
        elif kind == "url":
            parsed = urlparse(t)
            if not parsed.scheme or not parsed.netloc:
                raise ValueError(f"URL scope tidak valid: {self.target}")
            t = f"{parsed.scheme}://{parsed.netloc.lower()}{parsed.path or '/'}"
        else:
            raise ValueError(f"tipe scope tidak dikenal: {self.type}")
        return ScopeRule(target=t, type=kind, engagement=self.engagement)


def extract_host(target: str) -> str:
    """Ambil host dari URL, host:port, [ipv6]:port, atau hostname/IP polos."""
    raw = (target or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        try:
            return (urlparse(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            return ""
    # coba sebagai IP polos dulu (termasuk IPv6)
    try:
        return str(ipaddress.ip_address(raw.strip("[]")))
    except ValueError:
        pass
    # [ipv6]:port
    if raw.startswith("["):
        end = raw.find("]")
        if end > 0:
            return raw[1:end].lower()
    host = raw.split("/", 1)[0]
    # host:port (hanya bila satu titik dua dan suffix numerik)
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            host = name
    return host.lower().rstrip(".")


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_url_host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().rstrip(".")


class ScopeGuard:
    def __init__(self, rules: Iterable[ScopeRule | tuple | dict] = (), engagement: str | None = None):
        self.engagement = engagement
        self.rules: list[ScopeRule] = []
        for r in rules:
            try:
                if isinstance(r, ScopeRule):
                    self.rules.append(r.normalized())
                elif isinstance(r, dict):
                    self.rules.append(ScopeRule(r["target"], r["type"], r.get("engagement", engagement or "")).normalized())
                else:
                    target, kind = r[0], r[1]
                    self.rules.append(ScopeRule(target, kind, engagement or "").normalized())
            except ValueError:
                continue

    # ---- konstruksi ----
    @classmethod
    def from_db(cls, engagement_or_rules: str | Iterable[ScopeRule] = (), engagement: str | None = None) -> "ScopeGuard":
        """Bila argumen string: muat aturan engagement tsb dari DB. Bila iterable: pakai langsung."""
        if isinstance(engagement_or_rules, str):
            eng = engagement_or_rules
            rows = db.query("SELECT target, type, engagement FROM scopes WHERE engagement = ?", (eng,))
            return cls(rows, engagement=eng)
        return cls(engagement_or_rules, engagement=engagement)

    @classmethod
    def load(cls, engagement: str) -> "ScopeGuard":
        rows = db.query("SELECT target, type, engagement FROM scopes WHERE engagement = ?", (engagement,))
        return cls(rows, engagement=engagement)

    def add(self, target: str, kind: str) -> ScopeRule:
        rule = ScopeRule(target, kind, self.engagement or "").normalized()
        self.rules.append(rule)
        return rule

    def __len__(self) -> int:
        return len(self.rules)

    def describe(self) -> list[dict]:
        return [{"target": r.target, "type": r.type, "engagement": r.engagement} for r in self.rules]

    # ---- pengecekan ----
    def _match_host(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        if not host or any(c not in _HOST_RE_CHARS for c in host):
            return False
        for rule in self.rules:
            if rule.type == "domain":
                if host == rule.target or host.endswith("." + rule.target):
                    return True
            elif rule.type == "wildcard":
                suffix = rule.target[2:] if rule.target.startswith("*.") else rule.target
                if host.endswith("." + suffix) and host != suffix:
                    return True
            elif rule.type == "url":
                parsed = urlparse(rule.target)
                if host == (parsed.hostname or "").lower():
                    return True
        return False

    def _match_ip(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        for rule in self.rules:
            if rule.type == "ip":
                try:
                    if addr == ipaddress.ip_address(rule.target):
                        return True
                except ValueError:
                    continue
            elif rule.type == "cidr":
                try:
                    if addr in ipaddress.ip_network(rule.target, strict=False):
                        return True
                except ValueError:
                    continue
        return False

    def _match_url(self, url: str) -> bool:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            return False
        if is_ip(host):
            return self._match_ip(host)
        path = parsed.path or "/"
        for rule in self.rules:
            if rule.type == "domain":
                if host == rule.target or host.endswith("." + rule.target):
                    return True
            elif rule.type == "wildcard":
                suffix = rule.target[2:] if rule.target.startswith("*.") else rule.target
                if host.endswith("." + suffix) and host != suffix:
                    return True
            elif rule.type == "url":
                rp = urlparse(rule.target)
                if host == (rp.hostname or "").lower():
                    rpath = rp.path or "/"
                    if rpath == "/" or path == rpath.rstrip("/") or path.startswith(rpath.rstrip("/") + "/"):
                        return True
        return False

    def check(self, target: str) -> tuple[bool, str]:
        """Periksa target (URL/host/IP). Return (allowed, alasan)."""
        raw = (target or "").strip()
        if not raw:
            return False, "target kosong"
        if not self.rules:
            return False, "scope kosong — tambahkan allowlist scope terlebih dahulu"
        if "://" in raw and not raw.startswith("*."):
            ok = self._match_url(raw)
            host = normalize_url_host(raw)
            return (True, f"diizinkan oleh scope ({host})") if ok else (False, f"target di luar scope: {raw}")
        host = extract_host(raw)
        if not host:
            return False, f"target tidak valid: {raw}"
        if is_ip(host):
            ok = self._match_ip(host)
        else:
            ok = self._match_host(host)
            if not ok:
                # url rule yang hanya berisi host juga mencocokkan host polos
                for rule in self.rules:
                    if rule.type == "url" and host == (urlparse(rule.target).hostname or "").lower():
                        ok = True
                        break
        return (True, f"diizinkan oleh scope ({host})") if ok else (False, f"target di luar scope: {host}")

    def require(self, target: str) -> str:
        """Raises ScopeError bila target di luar scope; return host."""
        ok, reason = self.check(target)
        if not ok:
            raise ScopeError(reason)
        return extract_host(target) if "://" not in target else normalize_url_host(target)

    def allows_url(self, url: str) -> bool:
        return self.check(url)[0]

    def allows_host(self, host: str) -> bool:
        return self.check(host)[0]

    def allows_ip(self, ip: str) -> bool:
        return self._match_ip(ip) if self.rules else False


def add_scope(engagement: str, target: str, kind: str) -> ScopeRule:
    rule = ScopeRule(target, kind, engagement).normalized()
    db.execute(
        "INSERT INTO scopes(engagement, target, type, created_at) VALUES(?,?,?,?) "
        "ON CONFLICT(engagement, target, type) DO NOTHING",
        (engagement, rule.target, rule.type, db.now_iso()),
    )
    return rule


def list_scopes(engagement: str | None = None) -> list[dict]:
    if engagement:
        return db.query("SELECT * FROM scopes WHERE engagement = ? ORDER BY id", (engagement,))
    return db.query("SELECT * FROM scopes ORDER BY engagement, id")


def remove_scope(scope_id: int) -> bool:
    row = db.query_one("SELECT id FROM scopes WHERE id = ?", (scope_id,))
    if not row:
        return False
    db.execute("DELETE FROM scopes WHERE id = ?", (scope_id,))
    return True


def guard_from_args(target: str | None = None, engagement: str | None = None, explicit_scope: str | None = None) -> ScopeGuard:
    """Helper CLI: scope dari --scope (domain) atau engagement di DB.

    Bila --scope diberikan, domain tsb (dan subdomainnya) diizinkan. Bila
    engagement diberikan, aturan DB dipakai. Bila keduanya kosong → guard kosong
    (deny all) agar pemanggil bisa memutuskan.
    """
    rules: list[ScopeRule] = []
    if explicit_scope:
        for item in [s.strip() for s in explicit_scope.split(",") if s.strip()]:
            kind = "cidr" if "/" in item and is_ip(item.split("/")[0]) else ("ip" if is_ip(item) else ("wildcard" if item.startswith("*.") else "domain"))
            rules.append(ScopeRule(item, kind).normalized())
    if engagement:
        rules.extend(ScopeGuard.load(engagement).rules)
    return ScopeGuard(rules, engagement=engagement)
