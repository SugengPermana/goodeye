"""Email & breach OSINT: discovery, candidate generation, validasi MX, breach adapter.

Etika/ruang lingkup:
- Hanya mengambil halaman publik (team/contact/about) dan API publik ber-key.
- SMTP RCPT probe OFF secara default (config ``features.smtp_probe``), rate-limited.
- Semua adapter API degradasi anggun bila key belum diisi.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any, Callable
from urllib.parse import urljoin, urlparse

from ...core.findings import Finding
from ...core.http import HttpClient
from ...core.settings import integration
from ..recon.dns import make_resolver, query_records

EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}\b")
_IGNORE_DOMAINS = {
    "example.com", "example.org", "email.com", "domain.com", "sentry.io", "wixpress.com",
    "schema.org", "w3.org", "googleapis.com", "gstatic.com", "cloudflare.com", "jquery.com",
}
_IGNORE_LOCAL = {"noreply", "no-reply", "donotreply", "postmaster", "webmaster", "abuse", "root", "admin@example"}
DISCOVERY_PATHS = ["", "contact", "contact-us", "about", "about-us", "team", "company", "support", "imprint", "impressum", "kontak", "tentang"]
_JS_EMAIL_HINT = re.compile(r"(?i)(?:mailto:|[\"']|>)([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24})")


def extract_emails(text: str, domain: str | None = None) -> list[str]:
    """Ekstrak email dari HTML/JS; buang placeholder & (opsional) filter domain."""
    found: list[str] = []
    seen: set[str] = set()
    for m in EMAIL_RE.finditer(text or ""):
        email = m.group(0).strip(".").lower()
        local, _, host = email.partition("@")
        if not host or "." not in host:
            continue
        if host in _IGNORE_DOMAINS or host.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".js", ".css")):
            continue
        if local in _IGNORE_LOCAL or local.startswith(("noreply", "no-reply", "donotreply")):
            continue
        if domain and not (host == domain.lower() or host.endswith("." + domain.lower())):
            continue
        if len(email) > 254 or email in seen:
            continue
        seen.add(email)
        found.append(email)
    return found


def decode_cloudflare_emails(html: str) -> list[str]:
    """Decode proteksi email Cloudflare (data-cfemail)."""
    out: list[str] = []
    for m in re.finditer(r'data-cfemail="([0-9a-fA-F]+)"', html or ""):
        raw = bytes.fromhex(m.group(1))
        if not raw:
            continue
        key = raw[0]
        decoded = "".join(chr(b ^ key) for b in raw[1:])
        out.extend(extract_emails(decoded))
    return out


def generate_candidates(first: str, last: str | None, domain: str, *, include_initials: bool = True) -> list[str]:
    """Kandidat email dari nama + domain. Urutan berdasarkan pola paling umum."""
    f = re.sub(r"[^a-z]", "", (first or "").lower())
    l = re.sub(r"[^a-z]", "", (last or "").lower())
    domain = (domain or "").lower().strip().lstrip("@")
    if not f or not domain:
        return []
    patterns: list[str] = []
    if l:
        patterns += [
            f"{f}.{l}", f"{f}{l}", f"{f}_{l}", f"{f}-{l}", f"{f[0]}{l}", f"{f}{l[0]}",
            f"{l}.{f}", f"{l}{f}", f"{l}", f"{l}.{f[0]}", f"{f[0]}.{l}", f"{f[0]}_{l}",
        ]
        if include_initials:
            patterns += [f"{f[0]}{l[0]}", f"{f}.{l[0]}", f"{f[0]}-{l}"]
    else:
        patterns += [f, f"{f}1", f"{f}.{f}", f"{f}123"]
    out: list[str] = []
    for p in patterns:
        email = f"{p}@{domain}"
        if email not in out:
            out.append(email)
    return out


def valid_email_syntax(email: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}", email or ""))


def _domain_of(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower().strip(".")


async def check_mx(email: str, resolver: Any = None) -> dict[str, Any]:
    domain = _domain_of(email)
    if not domain:
        return {"email": email, "syntax": False, "mx": [], "has_mx": False}
    syntax = valid_email_syntax(email)
    records = await query_records(domain, ["MX"], resolver=resolver or make_resolver(4.0))
    mx_records = sorted(records.get("MX", []), key=lambda v: int(v.split()[0]) if v.split() and v.split()[0].isdigit() else 999)
    hosts = [r.split()[-1].rstrip(".") for r in mx_records if r.strip()]
    return {"email": email, "syntax": syntax, "mx": hosts, "has_mx": bool(hosts), "disposable_hint": False}


async def smtp_probe(email: str, mx_hosts: list[str], *, timeout: float = 6.0, helo: str = "goodseye.local",
                     mail_from: str = "verify@example.com") -> dict[str, Any]:
    """SMTP RCPT probe (opsional, off by default). Hanya satu koneksi ringan per MX."""
    for host in mx_hosts[:2]:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, 25), timeout=timeout)
        except Exception as exc:
            continue
        try:
            async def read_reply() -> tuple[int, str]:
                lines: list[str] = []
                code = 0
                while True:
                    raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    lines.append(line)
                    if len(line) >= 3 and line[:3].isdigit():
                        code = int(line[:3])
                        if len(line) == 3 or line[3] != "-":
                            break
                return code, " ".join(lines)

            code, banner = await read_reply()
            if code >= 400:
                continue
            writer.write(f"EHLO {helo}\r\n".encode())
            await writer.drain()
            await read_reply()
            writer.write(f"MAIL FROM:<{mail_from}>\r\n".encode())
            await writer.drain()
            code, _ = await read_reply()
            if code >= 400:
                continue
            writer.write(f"RCPT TO:<{email}>\r\n".encode())
            await writer.drain()
            code, reply = await read_reply()
            writer.write(b"QUIT\r\n")
            await writer.drain()
            verdict = "accepted" if 200 <= code < 300 else ("temporary" if 400 <= code < 500 else "rejected")
            return {"mx": host, "code": code, "verdict": verdict, "reply": reply[:200]}
        except Exception:
            continue
        finally:
            try:
                writer.close()
            except Exception:
                pass
    return {"probed": False, "reason": "tidak ada MX yang merespons di port 25"}


async def discover_emails(client: HttpClient, base_url: str, *, domain: str | None = None,
                          paths: list[str] | None = None, log: Callable[[str], None] | None = None) -> list[dict[str, Any]]:
    """Scrape halaman publik umum untuk menemukan email."""
    base = base_url if "://" in base_url else "https://" + base_url
    domain = (domain or urlparse(base).hostname or "").lower()
    found: dict[str, dict[str, Any]] = {}

    async def fetch(path: str) -> None:
        url = urljoin(base.rstrip("/") + "/", path)
        try:
            resp = await client.get(url, follow_redirects=True, timeout=12.0)
        except Exception:
            return
        if resp.status_code >= 400 or "text" not in resp.headers.get("content-type", "text/html").lower():
            if "javascript" not in resp.headers.get("content-type", "").lower():
                return
        text = resp.text[:1_500_000]
        emails = extract_emails(text, domain) + [e for e in decode_cloudflare_emails(text) if e.endswith("@" + domain)]
        for e in emails:
            item = found.setdefault(e, {"email": e, "sources": [], "domain": domain})
            if url not in item["sources"]:
                item["sources"].append(url)
        for src in re.findall(r'(?:src|href)=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', text, flags=re.I)[:8]:
            js_url = urljoin(url, src)
            if urlparse(js_url).hostname != urlparse(base).hostname:
                continue
            try:
                js = await client.get(js_url, timeout=10.0)
            except Exception:
                continue
            for e in extract_emails(js.text[:1_000_000], domain):
                item = found.setdefault(e, {"email": e, "sources": [], "domain": domain})
                if js_url not in item["sources"]:
                    item["sources"].append(js_url)

    await asyncio.gather(*(fetch(p) for p in (paths or DISCOVERY_PATHS)))
    result = list(found.values())
    if log:
        log(f"  email discovery: {len(result)} email dari {len(paths or DISCOVERY_PATHS)} halaman")
    return result


# --------------------------------------------------------------------------
# Breach adapters
# --------------------------------------------------------------------------
async def pwned_password_count(password: str, client: HttpClient) -> dict[str, Any]:
    """HIBP Pwned Passwords k-anonymity (tanpa API key, password tidak pernah dikirim utuh)."""
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        resp = await client.get(f"https://api.pwnedpasswords.com/range/{prefix}", allow_out_of_scope=True, timeout=12.0)
    except Exception as exc:
        return {"checked": False, "error": str(exc)}
    if resp.status_code != 200:
        return {"checked": False, "error": f"HTTP {resp.status_code}"}
    count = 0
    for line in resp.text.splitlines():
        part, _, num = line.partition(":")
        if part.strip().upper() == suffix:
            count = int(num.strip() or 0)
            break
    return {"checked": True, "pwned": count > 0, "count": count, "source": "pwnedpasswords"}


async def hibp_email_breaches(email: str, client: HttpClient, api_key: str | None = None) -> dict[str, Any]:
    key = api_key or integration("hibp_api_key")
    if not key:
        return {"email": email, "checked": False, "breaches": [], "note": "HIBP API key belum diatur di Settings (integrations.hibp_api_key)"}
    try:
        resp = await client.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            params={"truncateResponse": "false"},
            headers={"hibp-api-key": key, "User-Agent": "Goods-Eye-OSINT"},
            allow_out_of_scope=True,
        )
    except Exception as exc:
        return {"email": email, "checked": False, "breaches": [], "note": f"request gagal: {exc}"}
    if resp.status_code == 404:
        return {"email": email, "checked": True, "breaches": [], "source": "hibp"}
    if resp.status_code == 200:
        rows = resp.json()
        breaches = [{
            "name": b.get("Name"), "title": b.get("Title"), "date": b.get("BreachDate"),
            "pwn_count": b.get("PwnCount"), "data_classes": b.get("DataClasses") or [],
        } for b in rows if isinstance(b, dict)]
        return {"email": email, "checked": True, "breaches": breaches, "source": "hibp"}
    if resp.status_code == 401:
        return {"email": email, "checked": False, "breaches": [], "note": "HIBP API key tidak valid"}
    return {"email": email, "checked": False, "breaches": [], "note": f"HIBP HTTP {resp.status_code}"}


async def dehashed_lookup(email: str, client: HttpClient) -> dict[str, Any]:
    key = integration("dehashed_api_key")
    user = integration("dehashed_email")
    if not key or not user:
        return {"email": email, "checked": False, "entries": [], "note": "Dehashed belum dikonfigurasi"}
    import base64

    auth = base64.b64encode(f"{user}:{key}".encode()).decode()
    try:
        resp = await client.get(
            "https://api.dehashed.com/search",
            params={"query": f'email:"{email}"', "size": "20"},
            headers={"Authorization": f"Basic {auth}", "Accept": "application/json"},
            allow_out_of_scope=True,
        )
    except Exception as exc:
        return {"email": email, "checked": False, "entries": [], "note": f"request gagal: {exc}"}
    if resp.status_code != 200:
        return {"email": email, "checked": False, "entries": [], "note": f"Dehashed HTTP {resp.status_code}"}
    data = resp.json() if resp.text.strip().startswith("{") else {}
    entries = []
    for row in (data.get("entries") or [])[:20]:
        if not isinstance(row, dict):
            continue
        entries.append({
            "database": row.get("database_name") or row.get("database"),
            "email": row.get("email"),
            "password_masked": "•••" if row.get("password") else "",
            "hashed_password_masked": "•••" if row.get("hashed_password") else "",
            "fields": [k for k in ("name", "username", "phone", "address", "ip_address") if row.get(k)],
        })
    return {"email": email, "checked": True, "entries": entries, "source": "dehashed"}


async def leakcheck_lookup(email: str, client: HttpClient) -> dict[str, Any]:
    key = integration("leakcheck_api_key")
    if not key:
        return {"email": email, "checked": False, "entries": [], "note": "LeakCheck API key belum dikonfigurasi"}
    try:
        resp = await client.get("https://leakcheck.io/api/v2/query/" + email, params={"type": "email"}, headers={"X-API-Key": key}, allow_out_of_scope=True)
    except Exception as exc:
        return {"email": email, "checked": False, "entries": [], "note": f"request gagal: {exc}"}
    if resp.status_code != 200:
        return {"email": email, "checked": False, "entries": [], "note": f"LeakCheck HTTP {resp.status_code}"}
    data = resp.json() if resp.text.strip().startswith("{") else {}
    entries = [{"source": r.get("source"), "fields": [k for k in (r.get("fields") or []) if k.lower() not in ("password", "hashed_password")]} for r in (data.get("result") or []) if isinstance(r, dict)]
    return {"email": email, "checked": True, "entries": entries[:20], "source": "leakcheck"}


async def gravatar_check(email: str, client: HttpClient) -> dict[str, Any]:
    digest = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    try:
        resp = await client.get(url, allow_out_of_scope=True, timeout=10.0)
    except Exception as exc:
        return {"email": email, "gravatar": False, "note": str(exc)}
    return {"email": email, "gravatar": resp.status_code == 200, "avatar_url": f"https://www.gravatar.com/avatar/{digest}", "profile_url": f"https://gravatar.com/{digest}"}


async def github_org_members(client: HttpClient, org: str, token: str = "", limit: int = 100) -> list[dict[str, Any]]:
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Goods-Eye/2.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        resp = await client.get(f"https://api.github.com/orgs/{org}/public_members", params={"per_page": str(min(limit, 100))}, headers=headers, allow_out_of_scope=True)
    except Exception:
        return []
    if resp.status_code != 200:
        return []
    rows = resp.json()
    members: list[dict[str, Any]] = []
    for row in rows if isinstance(rows, list) else []:
        login = row.get("login")
        if not login:
            continue
        entry = {"login": login, "profile": row.get("html_url")}
        try:
            detail = await client.get(f"https://api.github.com/users/{login}", headers=headers, allow_out_of_scope=True)
            if detail.status_code == 200:
                d = detail.json()
                entry.update({"name": d.get("name"), "company": d.get("company"), "blog": d.get("blog"), "email": d.get("email"), "twitter": d.get("twitter_username"), "location": d.get("location")})
        except Exception:
            pass
        members.append(entry)
    return members


async def github_commit_authors(client: HttpClient, repo: str, token: str = "", limit: int = 100) -> list[dict[str, Any]]:
    """Ambil author metadata dari commit publik (nama + email yang tampil di commit)."""
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Goods-Eye/2.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        resp = await client.get(f"https://api.github.com/repos/{repo}/commits", params={"per_page": str(min(limit, 100))}, headers=headers, allow_out_of_scope=True)
    except Exception:
        return []
    if resp.status_code != 200:
        return []
    authors: dict[str, dict[str, Any]] = {}
    for row in resp.json() if isinstance(resp.json(), list) else []:
        commit = (row or {}).get("commit") or {}
        author = commit.get("author") or {}
        email = (author.get("email") or "").lower()
        if not email:
            continue
        item = authors.setdefault(email, {"email": email, "name": author.get("name") or "", "commits": 0})
        item["commits"] += 1
        if author.get("name") and not item["name"]:
            item["name"] = author["name"]
    return list(authors.values())


async def run_email_osint(
    client: HttpClient,
    *,
    domain: str | None = None,
    base_url: str | None = None,
    names: list[str] | None = None,
    breach: bool = False,
    smtp_probe_enabled: bool = False,
    gravatar: bool = False,
    github_org: str | None = None,
    github_repo: str | None = None,
    token: str = "",
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Orkestrasi OSINT email: discovery halaman publik, kandidat nama, validasi MX, breach (opsional)."""
    emails: dict[str, dict[str, Any]] = {}
    if base_url and domain:
        for item in await discover_emails(client, base_url, domain=domain, log=log):
            emails.setdefault(item["email"], item)
    if domain and names:
        for raw in names:
            parts = raw.replace(",", " ").split()
            first = parts[0] if parts else ""
            last = " ".join(parts[1:]) if len(parts) > 1 else None
            for cand in generate_candidates(first, last, domain):
                emails.setdefault(cand, {"email": cand, "sources": ["generated_from_name"], "domain": domain, "candidate": True})

    resolver = make_resolver(4.0)
    results: list[dict[str, Any]] = []
    sem = asyncio.Semaphore(8)

    async def enrich(item: dict[str, Any]) -> None:
        email = item["email"]
        async with sem:
            mx = await check_mx(email, resolver)
            item.update(mx)
            if breach:
                item["breach_sources"] = []
                hibp = await hibp_email_breaches(email, client)
                item["breach_sources"].append(hibp)
                if not hibp.get("checked"):
                    dh = await dehashed_lookup(email, client)
                    if dh.get("checked"):
                        item["breach_sources"].append(dh)
                    lc = await leakcheck_lookup(email, client)
                    if lc.get("checked"):
                        item["breach_sources"].append(lc)
                item["breaches"] = [b for src in item["breach_sources"] for b in (src.get("breaches") or src.get("entries") or [])]
            if gravatar:
                item["gravatar"] = await gravatar_check(email, client)
            if smtp_probe_enabled and item.get("has_mx"):
                item["smtp_probe"] = await smtp_probe(email, item.get("mx") or [])
        results.append(item)

    github_emails: set[str] = set()
    if github_org or github_repo:
        gh_emails: list[dict[str, Any]] = []
        if github_org:
            for m in await github_org_members(client, github_org, token):
                if m.get("email"):
                    gh_emails.append({"email": m["email"].lower(), "name": m.get("name") or m.get("login")})
            if log:
                log(f"  GitHub org {github_org}: {len(gh_emails)} email publik")
        if github_repo:
            for a in await github_commit_authors(client, github_repo, token):
                gh_emails.append(a)
        for g in gh_emails:
            email = g["email"]
            if not valid_email_syntax(email):
                continue
            github_emails.add(email)
            entry = emails.setdefault(email, {"email": email, "sources": ["github"], "domain": _domain_of(email)})
            if "github" not in entry["sources"]:
                entry["sources"].append("github")
            if g.get("name") and not entry.get("name"):
                entry["name"] = g["name"]
            entry["source_detail"] = "github"

    await asyncio.gather(*(enrich(item) for item in list(emails.values())))
    results.sort(key=lambda r: (not r.get("has_mx", False), r["email"]))
    confirmed = [r["email"] for r in results if not r.get("candidate")]
    candidates = [r["email"] for r in results if r.get("candidate")]
    return {
        "domain": domain or "",
        "emails": results,
        "confirmed": confirmed,
        "candidates": candidates,
        "summary": {"total": len(results), "confirmed": len(confirmed), "candidates": len(candidates), "with_mx": sum(1 for r in results if r.get("has_mx"))},
    }


def email_findings(report: dict[str, Any], target: str) -> list[Finding]:
    findings: list[Finding] = []
    for item in report.get("emails") or []:
        if item.get("breaches"):
            breach_names = []
            for b in item["breaches"][:12]:
                label = b.get("title") or b.get("name") or b.get("database") or b.get("source") or "breach"
                breach_names.append(str(label))
            findings.append(Finding(
                target=target,
                module="osint/email_breach",
                name=f"Email terekspos dalam kebocoran data: {item['email']}",
                severity="high" if len(item["breaches"]) >= 3 else "medium",
                confidence="high" if any((s.get("source") == "hibp") for s in item.get("breach_sources") or []) else "medium",
                evidence=f"Email: {item['email']}\nSumber: {', '.join(s.get('source') or s.get('note') or 'adapter' for s in item.get('breach_sources') or [])}\nBreach: {', '.join(breach_names)}\nKelas data contoh: {', '.join(str(x) for x in (item['breaches'][0].get('data_classes') or []))}",
                remediation="Reset password akun terdampak, aktifkan 2FA, gunakan password manager & email alias, dan pantau phishing yang menargetkan email tersebut.",
                cwe="CWE-521",
                cvss=7.5,
                meta={"email": item["email"], "breaches": len(item["breaches"])},
            ))
        if item.get("gravatar", {}).get("gravatar"):
            findings.append(Finding(
                target=target, module="osint/email_breach", name=f"Gravatar publik terdeteksi: {item['email']}",
                severity="info", confidence="high",
                evidence=f"Email: {item['email']}\nAvatar: {item['gravatar'].get('avatar_url')}\nProfil: {item['gravatar'].get('profile_url')}",
                remediation="Hapus profil Gravatar atau gunakan email terpisah bila tidak ingin dikaitkan secara publik.", cwe="CWE-200",
                meta={"email": item["email"]},
            ))
    return findings
