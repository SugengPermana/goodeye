"""Pengujian autentikasi: password, sesi, CSRF, TOTP/2FA, rate-limit login."""
from __future__ import annotations

import time

import pytest

from conftest import extract_login_csrf, extract_pending, form_login


def test_password_policy_and_user_lifecycle():
    from goodseye import auth

    assert auth.password_problem("Pendek1!") is not None
    assert auth.password_problem("A" * 257) is not None
    assert "username" in (auth.password_problem("SayaGengSekali123!", "geng") or "").lower()
    assert auth.password_problem("aaaaaaaaaaaaaaaa") is not None
    assert auth.password_problem("SuperSecurePass123!", "geng") is None

    with pytest.raises(ValueError):
        auth.create_user("bad name", "SuperSecurePass123!")
    with pytest.raises(ValueError):
        auth.create_user("geng", "lemah")
    uid = auth.create_user("geng", "SuperSecurePass123!")
    with pytest.raises(ValueError):
        auth.create_user("GENG", "SuperSecurePass123!")
    assert auth.count_users() == 1

    row = auth.authenticate("GENG", "SuperSecurePass123!")
    assert row and row["id"] == uid
    assert auth.authenticate("geng", "salah") is None
    assert auth.authenticate("tidakada", "SuperSecurePass123!") is None

    pub = auth.get_user(uid)
    assert pub["username"] == "geng" and pub["totp_enabled"] is False
    assert "password_hash" not in pub

    with pytest.raises(ValueError):
        auth.change_password(uid, "salah", "PasswordBaruSekali456!")
    with pytest.raises(ValueError):
        auth.change_password(uid, "SuperSecurePass123!", "SuperSecurePass123!")
    auth.change_password(uid, "SuperSecurePass123!", "PasswordBaruSekali456!")
    assert auth.authenticate("geng", "SuperSecurePass123!") is None
    assert auth.authenticate("geng", "PasswordBaruSekali456!") is not None

    with pytest.raises(ValueError):
        auth.set_username(uid, "admin baru", "PasswordBaruSekali456!")
    assert auth.set_username(uid, "admin", "PasswordBaruSekali456!") == "admin"
    assert auth.get_user(uid)["username"] == "admin"


def test_sessions_revoke_and_csrf():
    from goodseye import auth

    uid = auth.create_user("geng", "SuperSecurePass123!")
    token1, sess1 = auth.create_session(uid, ip="127.0.0.1", user_agent="pytest")
    token2, sess2 = auth.create_session(uid, ip="127.0.0.2", user_agent="pytest-2")
    assert token1 != token2

    lookup = auth.lookup_session(token1)
    assert lookup and lookup["id"] == sess1["id"] and lookup["username"] == "geng"
    assert auth.lookup_session("token-palsu") is None

    listed = auth.list_sessions(uid)
    assert {s["id"] for s in listed if s["active"]} == {sess1["id"], sess2["id"]}

    assert auth.verify_session_csrf(lookup, lookup["csrf_token"]) is True
    assert auth.verify_session_csrf(lookup, "salah") is False
    assert auth.verify_session_csrf(None, "x") is False

    # form CSRF: purpose & signature terikat
    tok = auth.issue_form_csrf("login")
    assert auth.verify_form_csrf(tok, "login") is True
    assert auth.verify_form_csrf(tok, "2fa") is False
    assert auth.verify_form_csrf(tok + "x", "login") is False
    assert auth.verify_form_csrf("bukan.token.valid", "login") is False
    assert auth.verify_form_csrf(None, "login") is False

    # revoke session lain, sesi sekarang tetap aktif
    revoked = auth.revoke_other_sessions(uid, keep_session_id=sess1["id"])
    assert revoked == 1
    assert auth.lookup_session(token1) is not None
    assert auth.lookup_session(token2) is None
    assert auth.revoke_session(sess1["id"], user_id=uid) is True
    assert auth.lookup_session(token1) is None

    # sesi kedaluwarsa tidak valid & dibersihkan
    token3, _ = auth.create_session(uid, ttl_hours=0.0001)
    time.sleep(0.5)
    assert auth.lookup_session(token3) is None
    assert auth.cleanup_expired_sessions() >= 1


def test_totp_recovery_codes_and_2fa_lifecycle():
    from goodseye import auth

    # Vektor uji RFC 6238 (SHA1, T=59 dtk, 6 digit): 287082
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert auth.totp_code(secret, for_time=59) == "287082"
    current_code = auth.totp_code(secret)
    assert auth.totp_verify(secret, current_code, window=0) is True
    assert auth.totp_verify(secret, "000000", window=0) is False
    assert auth.totp_verify("", current_code) is False
    assert auth.totp_verify(secret, "abc") is False

    uid = auth.create_user("geng", "SuperSecurePass123!")
    setup = auth.totp_setup(uid)
    assert "otpauth://totp/" in setup["otpauth_uri"] and "secret=" in setup["otpauth_uri"]
    with pytest.raises(ValueError):
        auth.totp_confirm(uid, "000000")
    codes = auth.totp_confirm(uid, auth.totp_code(setup["secret"]))
    assert len(codes) == 8 and len(set(codes)) == 8
    assert auth.get_user(uid)["totp_enabled"] is True
    with pytest.raises(ValueError):
        auth.totp_setup(uid)

    assert auth.totp_verify_user(uid, auth.totp_code(setup["secret"])) is True
    assert auth.totp_verify_user(uid, "123") is False
    assert auth.verify_recovery_code(uid, codes[0]) is True
    assert auth.verify_recovery_code(uid, codes[0]) is False  # sekali pakai
    assert auth.verify_recovery_code(uid, "tidak-ada") is False

    with pytest.raises(ValueError):
        auth.regenerate_recovery_codes(uid, "salah")
    fresh = auth.regenerate_recovery_codes(uid, "SuperSecurePass123!")
    assert len(fresh) == 8 and fresh[0] != codes[1]
    assert auth.verify_recovery_code(uid, codes[1]) is False
    assert auth.verify_recovery_code(uid, fresh[0]) is True

    with pytest.raises(ValueError):
        auth.totp_disable(uid, "salah")
    auth.totp_disable(uid, "SuperSecurePass123!")
    assert auth.get_user(uid)["totp_enabled"] is False
    assert auth.totp_verify_user(uid, auth.totp_code(setup["secret"])) is False


def test_login_guard_lockout_and_reset():
    from goodseye.core.ratelimit import LoginGuard

    now = [1000.0]
    guard = LoginGuard(max_attempts=3, window_seconds=60, lockout_seconds=120, clock=lambda: now[0])
    assert guard.check("1.2.3.4", "Geng") == (True, 0)
    assert guard.record_failure("1.2.3.4", "geng") == (False, 0)
    assert guard.remaining("1.2.3.4", "geng") == 2
    assert guard.record_failure("1.2.3.4", "geng") == (False, 0)
    locked, secs = guard.record_failure("1.2.3.4", "geng")
    assert locked is True and secs == 120
    assert guard.check("1.2.3.4", "geng")[0] is False
    assert guard.check("5.6.7.8", "geng")[0] is True

    now[0] += 121
    assert guard.check("1.2.3.4", "geng") == (True, 0)
    assert guard.remaining("1.2.3.4", "geng") == 3
    guard.record_failure("1.2.3.4", "geng")
    guard.record_success("1.2.3.4", "geng")
    assert guard.remaining("1.2.3.4", "geng") == 3
    guard.record_failure("1.2.3.4", "geng")
    guard.reset()
    assert guard.remaining("1.2.3.4", "geng") == 3


def test_pending_token_and_safe_next():
    from goodseye.web import routes_auth

    tok = routes_auth.issue_pending(42)
    assert routes_auth.verify_pending(tok) == 42
    assert routes_auth.verify_pending(tok + "x") is None
    assert routes_auth.verify_pending("1.2.3") is None
    assert routes_auth.verify_pending("") is None

    assert routes_auth.safe_next("/scans?x=1") == "/scans?x=1"
    assert routes_auth.safe_next("/nik") == "/nik"
    for bad in ("", "https://evil.example", "//evil.example", "/\\evil", "/a\nb", "scans", "javascript:alert(1)"):
        assert routes_auth.safe_next(bad) == "/"
    assert routes_auth.safe_next("/" + "a" * 400) == "/"


def test_login_page_and_password_flow(web):
    from goodseye import auth

    # belum ada pengguna -> notice
    r = web.get("/login")
    assert r.status_code == 200
    assert "Belum ada pengguna" in r.text
    assert "Goods Eye" in r.text

    # belum login -> API 401 & root redirect
    r = web.get("/api/bootstrap")
    assert r.status_code == 401 and r.json()["ok"] is False
    r = web.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"

    auth.create_user("geng", "SuperSecurePass123!")

    # CSRF salah
    r = web.post("/login", data={"username": "geng", "password": "SuperSecurePass123!", "csrf_token": "salah"})
    assert r.status_code == 400 and "kedaluwarsa" in r.text.lower()

    # password salah -> 401 + sisa percobaan
    r = form_login(web, "geng", "password-salah")
    assert r.status_code == 401
    assert "Username atau password salah" in r.text
    assert "Sisa percobaan sebelum dikunci: 4" in r.text

    # open redirect dinetralkan, cookie diset HttpOnly + SameSite strict
    page = web.get("/login?next=//evil.example")
    csrf = extract_login_csrf(page.text)
    r = web.post(
        "/login",
        data={"username": "geng", "password": "SuperSecurePass123!", "csrf_token": csrf, "next": "//evil.example"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/"
    set_cookie = r.headers.get("set-cookie", "").lower()
    assert "ge_session=" in set_cookie and "httponly" in set_cookie and "samesite=strict" in set_cookie

    # sudah login -> GET /login diarahkan
    r = web.get("/login?next=/nik", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/nik"

    # logout mencabut sesi
    boot = web.get("/api/bootstrap")
    assert boot.status_code == 200 and boot.json()["ok"] is True
    csrf = boot.json()["csrf_token"]
    assert web.post("/api/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 200
    assert web.get("/api/bootstrap").status_code == 401
    assert web.get("/", follow_redirects=False).status_code == 303


def test_login_lockout_http(web):
    from goodseye import auth
    from goodseye.core.ratelimit import LoginGuard

    auth.create_user("geng", "SuperSecurePass123!")
    web.app.state.login_guard = LoginGuard(max_attempts=2, window_seconds=60, lockout_seconds=60)

    r1 = form_login(web, "geng", "salah-sekali")
    assert r1.status_code == 401 and "Sisa percobaan sebelum dikunci: 1" in r1.text
    r2 = form_login(web, "geng", "salah-dua-kali")
    assert r2.status_code == 429
    assert r2.headers.get("retry-after") == "60"
    assert "dikunci sementara" in r2.text.lower()

    # walaupun password benar, selama terkunci tetap 429
    r3 = form_login(web, "geng", "SuperSecurePass123!")
    assert r3.status_code == 429 and "Retry-After" in r3.headers


def test_login_2fa_flow_with_totp_and_recovery(web):
    from goodseye import auth

    uid = auth.create_user("geng", "SuperSecurePass123!")
    setup = auth.totp_setup(uid)
    codes = auth.totp_confirm(uid, auth.totp_code(setup["secret"]))

    # langkah 1: password benar -> form TOTP (belum ada cookie sesi)
    page = web.get("/login")
    csrf = extract_login_csrf(page.text)
    r = web.post(
        "/login",
        data={"username": "geng", "password": "SuperSecurePass123!", "csrf_token": csrf, "next": "/scans"},
        follow_redirects=False,
    )
    assert r.status_code == 200
    assert 'name="pending"' in r.text and 'action="/login/2fa"' in r.text
    assert web.cookies.get("ge_session") is None
    pending = extract_pending(r.text)
    csrf2 = extract_login_csrf(r.text)

    # CSRF 2FA salah
    r_bad_csrf = web.post("/login/2fa", data={"code": "000000", "pending": pending, "csrf_token": "salah", "next": "/scans"})
    assert r_bad_csrf.status_code == 400

    # kode salah -> 401
    r_bad = web.post("/login/2fa", data={"code": "000000", "pending": pending, "csrf_token": csrf2, "next": "/scans"})
    assert r_bad.status_code == 401
    assert "Kode autentikator atau recovery code tidak valid." in r_bad.text
    pending = extract_pending(r_bad.text)
    csrf2 = extract_login_csrf(r_bad.text)

    # kode TOTP benar -> cookie & redirect
    code = auth.totp_code(setup["secret"])
    r_ok = web.post(
        "/login/2fa",
        data={"code": code, "pending": pending, "csrf_token": csrf2, "next": "/scans"},
        follow_redirects=False,
    )
    assert r_ok.status_code == 303 and r_ok.headers["location"] == "/scans"
    assert web.cookies.get("ge_session")
    assert web.get("/api/bootstrap").status_code == 200

    # sesi kedua: login lagi pakai recovery code
    web.cookies.clear()
    page = web.get("/login")
    csrf = extract_login_csrf(page.text)
    r = web.post(
        "/login",
        data={"username": "geng", "password": "SuperSecurePass123!", "csrf_token": csrf, "next": "/"},
        follow_redirects=False,
    )
    pending = extract_pending(r.text)
    csrf2 = extract_login_csrf(r.text)
    r_rec = web.post(
        "/login/2fa",
        data={"code": codes[0], "pending": pending, "csrf_token": csrf2, "next": "/"},
        follow_redirects=False,
    )
    assert r_rec.status_code == 303
    assert web.cookies.get("ge_session")
