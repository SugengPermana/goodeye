"""Pengujian inti: crypto, redaksi, scope guard, wordlist, config."""
from __future__ import annotations

import hashlib

import pytest


def test_crypto_roundtrip_errors_and_mask(tmp_path, monkeypatch):
    from goodseye import config, crypto

    token = crypto.encrypt_str("rahasia-negara-123")
    assert token != "rahasia-negara-123"
    assert crypto.decrypt_str(token) == "rahasia-negara-123"
    assert crypto.decrypt_str(crypto.encrypt_str("")) == ""

    payload = {"a": 1, "b": ["x", "ü"], "nested": {"ok": True}}
    enc = crypto.encrypt_json(payload)
    assert crypto.decrypt_json(enc) == payload

    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_str(token[:-4] + "AAAA")
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_str(None)  # type: ignore[arg-type]

    assert crypto.mask("") == ""
    assert crypto.mask("abc") == "••••"
    assert crypto.mask("abcdef") == "••••••"
    assert crypto.mask("abcdefghij") == "abc…hij"
    assert crypto.mask("abcdefghij", visible=2) == "ab…ij"

    assert crypto.redact_token("Bearer abcdefghijklmnop") == "Bearer abcd…mnop"
    assert crypto.redact_token("Basic dXNlcjpwYXNz") == "Basic dXNl…YXNz"
    assert crypto.redact_token("plain_token_abcdefgh") == "plai…efgh"
    assert crypto.redact_token("") == ""

    assert len(crypto.random_token(16)) >= 16
    assert crypto.sha256_hex("abc") == hashlib.sha256(b"abc").hexdigest()
    k1 = crypto.derive_key("a")
    k2 = crypto.derive_key("b")
    assert len(k1) == 32 and k1 != k2 and crypto.derive_key("a") == k1

    assert (config.data_dir() / "key").exists()

    # Key berbeda di home lain -> ciphertext lama tidak dapat didekripsi
    old_token = token
    home2 = tmp_path / "home2"
    home2.mkdir()
    monkeypatch.setenv("GOODSEYE_HOME", str(home2))
    crypto._KEY_CACHE.clear()
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt_str(old_token)


def test_redaction_text_and_mapping():
    from goodseye.core.redaction import is_sensitive_key, redact_mapping, redact_text

    raw = (
        "Authorization: Bearer super-secret-token\n"
        '{"password": "hunter2", "user": "budi", "api_key": "k-12345"}\n'
        "postgres://admin:p4ssw0rd@db.local:5432/app\n"
        "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop\n"
        "aws=AKIAIOSFODNN7EXAMPLE\n"
    )
    out = redact_text(raw)
    assert "super-secret-token" not in out
    assert "hunter2" not in out
    assert "k-12345" not in out
    assert "p4ssw0rd" not in out
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "eyJhbGciOiJIUzI1NiJ9.eyJ" not in out
    assert "budi" in out and "db.local" in out
    assert "***REDACTED***" in out

    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----"
    red = redact_text(pem)
    assert "MIIEow" not in red and red.startswith("-----BEGIN PRIVATE KEY-----")

    assert redact_text("") == ""
    assert redact_text(None) == ""
    long_out = redact_text("x" * 100, limit=20)
    assert long_out.startswith("x" * 20) and "dipotong" in long_out

    assert is_sensitive_key("password") is True
    assert is_sensitive_key("api_key") is True
    assert is_sensitive_key("username") is False

    data = {
        "password": "p1",
        "auth_profile": "profil-aman",
        "note": "Bearer rahasiabanget",
        "nested": {"token": "tok", "count": 3},
        "items": [{"secret": "s1", "name": "x"}, "Authorization: Bearer zzzzzzzz"],
        "empty": "",
    }
    clean = redact_mapping(data)
    assert clean["password"] == "***REDACTED***"
    assert clean["auth_profile"] == "profil-aman"
    assert clean["nested"]["token"] == "***REDACTED***" and clean["nested"]["count"] == 3
    assert clean["items"][0]["secret"] == "***REDACTED***"
    assert "zzzzzzzz" not in clean["items"][1]
    assert clean["empty"] == ""
    kept = redact_mapping({"password": "p"}, keep={"password"})
    assert kept["password"] == "p"


def test_scope_guard_rules_and_deny_by_default():
    from goodseye.core.scope import ScopeError, ScopeGuard, ScopeRule, extract_host, guard_from_args, is_ip

    empty = ScopeGuard([])
    assert empty.check("example.com")[0] is False
    assert "scope kosong" in empty.check("example.com")[1]
    assert empty.check("")[0] is False

    # normalisasi & tipe
    assert ScopeRule("https://Example.COM/path", "domain").normalized().target == "example.com"
    assert ScopeRule("example.com", "wildcard").normalized().target == "*.example.com"
    assert ScopeRule("10.0.0.5", "ip").normalized().target == "10.0.0.5"
    assert ScopeRule("10.0.0.7/24", "cidr").normalized().target == "10.0.0.0/24"
    with pytest.raises(ValueError):
        ScopeRule("bukan-url", "url").normalized()
    with pytest.raises(ValueError):
        ScopeRule("x", "tipe-aneh").normalized()

    guard = ScopeGuard(
        [
            ("example.com", "domain"),
            ("*.wild.test", "wildcard"),
            ("10.0.0.5", "ip"),
            ("192.168.10.0/24", "cidr"),
            ("https://app.test/portal", "url"),
        ]
    )
    assert guard.allows_host("example.com")
    assert guard.allows_host("api.example.com")
    assert guard.allows_host("notexample.com") is False
    assert guard.allows_host("example.com.evil.net") is False

    assert guard.allows_host("a.wild.test")
    assert guard.allows_host("deep.a.wild.test")
    assert guard.allows_host("wild.test") is False

    assert guard.allows_ip("10.0.0.5")
    assert guard.allows_ip("10.0.0.6") is False
    assert guard.allows_ip("192.168.10.77")
    assert guard.check("192.168.10.77:8080")[0] is True

    assert guard.check("https://app.test/portal/dashboard")[0] is True
    assert guard.check("https://app.test/portalx")[0] is False
    assert guard.check("https://app.test/lain")[0] is False
    assert guard.check("https://example.com/apa-saja")[0] is True

    assert guard.require("api.example.com") == "api.example.com"
    with pytest.raises(ScopeError):
        guard.require("evil.example.org")
    with pytest.raises(ScopeError):
        guard.require("https://evil.example.org/x")
    # IPv6
    g6 = ScopeGuard([("2001:db8::/32", "cidr")])
    assert g6.check("2001:db8::1")[0] is True
    assert g6.check("[2001:db8::2]:443")[0] is True
    assert g6.check("2001:db9::1")[0] is False

    assert extract_host("https://Sub.Example.com:8443/x") == "sub.example.com"
    assert extract_host("example.com:8080") == "example.com"
    assert extract_host("10.1.2.3") == "10.1.2.3"
    assert extract_host("[2001:db8::1]:443") == "2001:db8::1"
    assert extract_host("") == ""
    assert is_ip("127.0.0.1") is True and is_ip("example.com") is False

    args = guard_from_args("https://x.test", "eng", "example.org,*.foo.test,10.9.9.0/24,8.8.8.8")
    assert args.allows_host("sub.example.org")
    assert args.allows_host("a.foo.test") and not args.allows_host("foo.test")
    assert args.allows_ip("10.9.9.9") and args.allows_ip("8.8.8.8")
    assert args.allows_host("x.test") is False


def test_scope_db_operations():
    from goodseye import db
    from goodseye.core import scope
    from goodseye.core.scope import ScopeGuard

    r1 = scope.add_scope("eng-1", "Example.com", "domain")
    assert r1.target == "example.com" and r1.type == "domain"
    # duplikat tidak menambah baris
    scope.add_scope("eng-1", "example.com", "domain")
    scope.add_scope("eng-1", "10.0.0.0/24", "cidr")
    scope.add_scope("eng-2", "lain.test", "domain")
    rows = scope.list_scopes("eng-1")
    assert len(rows) == 2

    guard = ScopeGuard.load("eng-1")
    assert len(guard) == 2 and guard.allows_host("api.example.com") and guard.allows_ip("10.0.0.9")
    assert guard.allows_host("lain.test") is False
    assert len(scope.list_scopes()) == 3

    assert scope.remove_scope(rows[0]["id"]) is True
    assert scope.remove_scope(99999) is False
    assert len(scope.list_scopes("eng-1")) == 1


def test_wordlists_builtin_and_custom(tmp_path, monkeypatch):
    from goodseye import config
    from goodseye.core import wordlist

    builtin = wordlist.available_wordlists()
    assert len(builtin) == 15
    for name in ("subdomains.txt", "paths-common.txt", "buckets.txt", "jwt-secrets.txt", "passwords.txt", "usernames.txt"):
        assert name in builtin
        path = wordlist.resolve_wordlist(name)
        assert path is not None and path.is_file()

    subs = wordlist.load_lines("subdomains.txt")
    assert subs and len(subs) == len(set(subs))
    assert wordlist.load_lines("subdomains.txt", limit=5) == subs[:5]
    assert wordlist.load_lines("tidak-ada.txt") == []

    # direktori wordlist kustom via env
    custom = tmp_path / "wl"
    custom.mkdir()
    (custom / "custom.txt").write_text("# komentar\nsatu\ndua\nsatu\n\n tiga \n", encoding="utf-8")
    monkeypatch.setenv("GOODSEYE_WORDLISTS", str(custom))
    assert config.wordlists_dir() == custom
    assert "custom.txt" in wordlist.available_wordlists()
    assert wordlist.resolve_wordlist("custom.txt") == custom / "custom.txt"
    assert wordlist.load_lines("custom.txt") == ["satu", "dua", "tiga"]
    # fallback ke wordlist paket bila tidak ada di direktori kustom
    assert wordlist.load_lines("jwt-secrets.txt", limit=3)
    assert wordlist.load_many(["custom.txt", "jwt-secrets.txt"], limit=4) == ["satu", "dua", "tiga", wordlist.load_lines("jwt-secrets.txt")[0]]


def test_config_defaults_and_paths(tmp_path, monkeypatch):
    from goodseye import config

    home = config.data_dir()
    assert home.exists() and home == tmp_path / "home"
    assert config.db_path() == home / "db.sqlite"
    assert config.key_path() == home / "key"
    assert config.reports_dir() == home / "reports" and config.reports_dir().is_dir()
    assert config.logs_dir().is_dir() and config.user_templates_dir().is_dir()
    assert config.package_data("wilayah.json").is_file()

    cfg = config.load_config()
    assert cfg["auth"]["password_min_length"] == 12
    assert cfg["scan"]["concurrency"] == 5
    assert "max_requests" in config.scan_defaults()
    assert config.cfg_get("features.passive_sources") is True
    assert config.cfg_get("tidak.ada", "fallback") == "fallback"

    # config.json parsial digabung dalam
    config.save_config({"scan": {"concurrency": 9}, "auth": {"totp_issuer": "Uji"}})
    merged = config.load_config()
    assert merged["scan"]["concurrency"] == 9
    assert merged["scan"]["timeout"] == 15  # default tetap
    assert merged["auth"]["totp_issuer"] == "Uji"
    assert merged["auth"]["password_min_length"] == 12
    # config rusak diabaikan, kembali ke default
    config.config_path().write_text("{rusak", encoding="utf-8")
    assert config.load_config()["scan"]["concurrency"] == 5
