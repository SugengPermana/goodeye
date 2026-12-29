"""Login form tester: deteksi field form + uji kredensial dari wordlist (rate-limited).

Alat ini hanya untuk target dalam scope yang diizinkan. Password kandidat tidak
pernah ditulis ke log; hanya hasil akhir (bila ditemukan) yang dikembalikan.
"""
from __future__ import annotations

import difflib
import itertools
import re
from typing import Any, Callable, Iterable
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ...core.http import HttpClient, RequestBudgetExceeded

USERNAME_HINTS = ("user", "email", "login", "uname", "username", "account", "userid", "user_id")
PASSWORD_HINTS = ("pass", "pwd", "password", "passwd")
FAILURE_WORDS = (
    "invalid", "incorrect", "wrong", "failed", "failure", "error", "denied",
    "salah", "gagal", "tidak valid", "tidak benar", "authentication failed",
    "login failed", "bad credentials", "try again", "unauthorized",
)
LOCKOUT_WORDS = (
    "too many attempts", "too many requests", "account locked", "account has been locked",
    "temporarily locked", "try again later", "coba lagi nanti", "terlalu banyak percobaan",
    "akun terkunci", "rate limit", "locked out", "please wait before",
)
SUCCESS_WORDS = (
    "logout", "log out", "sign out", "signout", "dashboard", "my account",
    "welcome", "profile", "settings", "keluar", "berhasil masuk",
)
RATE_LIMIT_STATUS = {429, 503}


def _blank_result(url: str, **extra: Any) -> dict[str, Any]:
    base = {
        "url": url,
        "action": "",
        "method": "POST",
        "username_field": "",
        "password_field": "",
        "form_found": False,
        "attempts": 0,
        "tested": 0,
        "found": False,
        "success": None,
        "rate_limited": False,
        "rate_limited_after": None,
        "baseline_status": None,
        "notes": [],
        "error": "",
    }
    base.update(extra)
    return base


def parse_login_form(html: str, page_url: str, *, username_field: str | None = None,
                     password_field: str | None = None, action: str | None = None,
                     method: str | None = None) -> dict[str, Any]:
    """Cari form login di HTML. Return info field + hidden input + action."""
    soup = BeautifulSoup(html or "", "html.parser")
    forms = list(soup.find_all("form"))
    chosen = None
    password_input = None
    for form in forms:
        pw = form.find("input", attrs={"type": re.compile(r"^password$", re.I)})
        if pw is not None:
            chosen = form
            password_input = pw
            break
    info: dict[str, Any] = {
        "form_found": chosen is not None,
        "action": "",
        "method": "POST",
        "username_field": "",
        "password_field": "",
        "hidden": {},
        "username_candidates": [],
    }
    if chosen is None:
        if username_field and password_field:
            info.update({
                "form_found": True,
                "action": urljoin(page_url, action or page_url),
                "method": (method or "POST").upper(),
                "username_field": username_field,
                "password_field": password_field,
            })
        return info

    raw_action = (action or chosen.get("action") or page_url).strip()
    info["action"] = urljoin(page_url, raw_action)
    info["method"] = (method or chosen.get("method") or "POST").strip().upper()
    if info["method"] not in ("GET", "POST"):
        info["method"] = "POST"

    pw_name = password_field or (password_input.get("name") if password_input else "") or ""
    info["password_field"] = pw_name

    user_input = None
    for inp in chosen.find_all("input"):
        itype = (inp.get("type") or "text").strip().lower()
        name = (inp.get("name") or "").strip()
        if not name:
            continue
        if itype == "hidden":
            info["hidden"][name] = inp.get("value") or ""
            continue
        if itype in ("password", "submit", "button", "checkbox", "radio", "reset", "file", "image"):
            continue
        hay = f"{name} {inp.get('id') or ''} {inp.get('placeholder') or ''}".lower()
        if any(h in hay for h in USERNAME_HINTS) or itype in ("email", "text", "tel"):
            if user_input is None or any(h in hay for h in USERNAME_HINTS):
                if user_input is None or not any(h in (f"{user_input.get('name') or ''} {user_input.get('id') or ''}".lower()) for h in USERNAME_HINTS):
                    user_input = inp
    if username_field:
        info["username_field"] = username_field
    elif user_input is not None:
        info["username_field"] = (user_input.get("name") or "").strip()
    elif chosen.find("input", attrs={"type": re.compile(r"^email$", re.I)}) is not None:
        info["username_field"] = (chosen.find("input", attrs={"type": re.compile(r"^email$", re.I)}).get("name") or "").strip()
    return info


def _compile_optional(pattern: str | None) -> re.Pattern[str] | None:
    if not pattern:
        return None
    try:
        return re.compile(pattern, re.I | re.M)
    except re.error:
        return re.compile(re.escape(pattern), re.I | re.M)


def _has_any(text: str, words: Iterable[str]) -> bool:
    low = (text or "").lower()
    return any(w in low for w in words)


def _similarity(a: str, b: str) -> float:
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if len(a) > 60_000:
        a = a[:60_000]
    if len(b) > 60_000:
        b = b[:60_000]
    return difflib.SequenceMatcher(None, a, b).ratio()


def _password_input_present(html: str) -> bool:
    try:
        soup = BeautifulSoup(html or "", "html.parser")
        return soup.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
    except Exception:  # noqa: BLE001
        return "type=\"password\"" in (html or "").lower() or "type='password'" in (html or "").lower()


def _classify(resp: Any, baseline: dict[str, Any], *, success_rx: re.Pattern[str] | None,
              failure_rx: re.Pattern[str] | None) -> tuple[bool, str]:
    """Return (success, reason)."""
    status = int(resp.status_code)
    body = resp.text or ""
    final_url = str(resp.url)
    location = resp.headers.get("location") or ""
    hay = body + "\n" + location
    base_url = baseline.get("url", "")
    base_body = baseline.get("body", "")

    if status in RATE_LIMIT_STATUS or _has_any(hay, LOCKOUT_WORDS):
        return False, "rate_limited"

    if success_rx is not None:
        if success_rx.search(body) or success_rx.search(location) or success_rx.search(final_url):
            return True, "success_regex cocok"
        return False, "success_regex tidak cocok"

    if failure_rx is not None:
        if failure_rx.search(hay):
            return False, "failure_regex cocok"
        # tidak ada pola gagal: anggap sukses hanya bila ada perubahan dari baseline
        if final_url != base_url or _similarity(body, base_body) < 0.92:
            return True, "failure_regex tidak cocok dan respons berubah"
        return False, "failure_regex tidak cocok tetapi respons sama dengan baseline"

    if 200 <= status < 400:
        if final_url and base_url and final_url.rstrip("/") != base_url.rstrip("/"):
            # redirect ke halaman non-login = indikasi sukses
            path = (urlparse(final_url).path or "/").lower()
            if not _password_input_present(body) or not any(k in path for k in ("login", "signin", "sign-in", "auth", "masuk")):
                return True, f"redirect ke {final_url}"
        current_has_pw = _password_input_present(body)
        base_has_pw = bool(baseline.get("has_password_input"))
        if base_has_pw and not current_has_pw:
            return True, "halaman login tidak lagi ditampilkan"
        sim = _similarity(body, base_body)
        base_fail = bool(baseline.get("failure_words")) or bool(baseline.get("has_password_input"))
        if sim < 0.86 and not _has_any(body, FAILURE_WORDS) and (base_fail or _has_any(body, SUCCESS_WORDS)):
            return True, f"respons berbeda signifikan dari baseline (similarity {sim:.2f})"
        if _has_any(body, SUCCESS_WORDS) and not _has_any(base_body, SUCCESS_WORDS) and sim < 0.97:
            return True, "respons memuat indikator sukses yang tidak ada di baseline"
        if status in (301, 302, 303, 307, 308) and location:
            loc_path = (urlparse(urljoin(final_url, location)).path or "").lower()
            if not any(k in loc_path for k in ("login", "signin", "sign-in", "auth", "error", "masuk")):
                return True, f"redirect ke {location}"
    return False, "tidak ada indikasi sukses"


def _looks_rate_limited(resp: Any) -> bool:
    if int(resp.status_code) in RATE_LIMIT_STATUS:
        return True
    hay = (resp.text or "") + "\n" + (resp.headers.get("location") or "")
    return _has_any(hay, LOCKOUT_WORDS)


async def run_login_test(
    client: HttpClient,
    url: str,
    *,
    usernames: Iterable[str] | None = None,
    passwords: Iterable[str] | None = None,
    username_field: str | None = None,
    password_field: str | None = None,
    method: str = "POST",
    extra_fields: dict[str, str] | None = None,
    success_regex: str | None = None,
    failure_regex: str | None = None,
    max_attempts: int = 50,
    detect_rate_limit: bool = True,
    stop_on_lockout: bool = True,
    log: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Uji form login dengan kombinasi username/password dari wordlist.

    Return dict: ``{url, action, method, username_field, password_field,
    form_found, attempts, tested, found, success, rate_limited,
    rate_limited_after, baseline_status, notes, error}``.
    """
    log = log or (lambda _m: None)
    result = _blank_result(url)
    notes: list[str] = result["notes"]
    success_rx = _compile_optional(success_regex)
    failure_rx = _compile_optional(failure_regex)
    usernames = [str(u).strip() for u in (usernames or []) if str(u).strip()]
    passwords = [str(p) for p in (passwords or []) if str(p) != ""]
    max_attempts = max(0, int(max_attempts or 0))

    try:
        page = await client.get(url, follow_redirects=True)
    except RequestBudgetExceeded as exc:
        result["error"] = f"budget request habis: {exc}"
        return result
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"gagal memuat halaman login: {str(exc)[:200]}"
        return result

    form = parse_login_form(page.text, str(page.url), username_field=username_field,
                            password_field=password_field, method=method)
    result["form_found"] = bool(form["form_found"])
    result["action"] = form["action"]
    result["method"] = form["method"]
    result["username_field"] = form["username_field"]
    result["password_field"] = form["password_field"]
    if not form["form_found"]:
        # tetap izinkan uji bila user menyebut field eksplisit
        if not (username_field and password_field):
            result["error"] = "form login tidak ditemukan (tidak ada input type=password)"
            return result
        result["action"] = form["action"] or url
        result["form_found"] = True

    if not result["username_field"] or not result["password_field"]:
        result["error"] = "field username/password tidak terdeteksi; isi username_field & password_field manual"
        return result
    if not usernames or not passwords:
        result["error"] = "wordlist username/password kosong"
        return result

    hidden = dict(form.get("hidden") or {})
    if extra_fields:
        hidden.update({str(k): str(v) for k, v in extra_fields.items()})

    def payload_for(u: str, p: str) -> dict[str, str]:
        # dict (bukan list of tuples): httpx AsyncClient menolak data list-of-tuples
        # sebagai sync stream.
        data: dict[str, str] = dict(hidden)
        data[result["username_field"]] = u
        data[result["password_field"]] = p
        return data

    async def submit(u: str, p: str) -> Any:
        data = payload_for(u, p)
        if result["method"] == "GET":
            return await client.request("GET", result["action"], params=data, follow_redirects=True,
                                        retry_on_block=False)
        return await client.request("POST", result["action"], data=data, follow_redirects=True,
                                    retry_on_block=False)

    # --- baseline dengan kredensial invalid acak ---
    baseline: dict[str, Any] = {}
    try:
        baseline_user = "__goodseye_invalid_user__"
        baseline_pass = "__goodseye_invalid_pass__"
        bresp = await submit(baseline_user, baseline_pass)
        bbody = bresp.text or ""
        baseline = {
            "status": int(bresp.status_code),
            "url": str(bresp.url),
            "body": bbody,
            "has_password_input": _password_input_present(bbody),
            "failure_words": _has_any(bbody, FAILURE_WORDS),
        }
        result["baseline_status"] = baseline["status"]
        if detect_rate_limit and _looks_rate_limited(bresp):
            result["rate_limited"] = True
            result["rate_limited_after"] = 0
            notes.append("Baseline invalid langsung memicu rate-limit/lockout; pengujian dihentikan.")
            return result
    except RequestBudgetExceeded as exc:
        result["error"] = f"budget request habis saat baseline: {exc}"
        return result
    except Exception as exc:  # noqa: BLE001
        # baseline gagal tidak fatal; lanjut dengan klasifikasi tanpa pembanding
        notes.append(f"Baseline gagal: {str(exc)[:160]}")
        baseline = {"status": None, "url": url, "body": "", "has_password_input": False, "failure_words": False}

    combos = itertools.product(usernames, passwords)
    tested = 0
    for u, p in combos:
        if tested >= max_attempts:
            notes.append(f"Batas max_attempts ({max_attempts}) tercapai.")
            break
        tested += 1
        result["tested"] = tested
        try:
            resp = await submit(u, p)
        except RequestBudgetExceeded as exc:
            notes.append(f"Budget request habis setelah {tested - 1} percobaan: {exc}")
            break
        except Exception as exc:  # noqa: BLE001
            notes.append(f"Percobaan #{tested} error: {str(exc)[:120]}")
            continue

        if detect_rate_limit and _looks_rate_limited(resp):
            result["rate_limited"] = True
            result["rate_limited_after"] = tested - 1
            notes.append(f"Rate-limit/lockout terdeteksi pada percobaan ke-{tested} setelah "
                         f"{tested - 1} percobaan berhasil diproses.")
            break

        ok, reason = _classify(resp, baseline, success_rx=success_rx, failure_rx=failure_rx)
        if ok:
            result["found"] = True
            result["success"] = {
                "username": u,
                "password": p,
                "status": int(resp.status_code),
                "final_url": str(resp.url),
                "reason": reason,
                "after_attempts": tested,
            }
            notes.append(f"Kredensial valid ditemukan pada percobaan ke-{tested} ({reason}).")
            log(f"  login tester: kredensial VALID ditemukan untuk user '{u}' pada percobaan ke-{tested}.")
            break
        if stop_on_lockout and detect_rate_limit and _has_any((resp.text or ""), LOCKOUT_WORDS):
            result["rate_limited"] = True
            result["rate_limited_after"] = tested
            notes.append("Pesan lockout terdeteksi di respons; pengujian dihentikan.")
            break

    result["attempts"] = result["tested"]
    if not result["found"] and tested:
        log(f"  login tester: {tested} percobaan, tidak ada kredensial yang cocok.")
    return result
