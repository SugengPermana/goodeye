"""Fixture bersama untuk pengujian Goods Eye.

Setiap tes mendapat GOODSEYE_HOME terisolasi (database, master key, dan data
user tidak pernah menyentuh ~/.goodseye) serta cache global direset.
"""
from __future__ import annotations

import re

import pytest


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("GOODSEYE_HOME", str(home))
    for name in (
        "GOODSEYE_WORDLISTS",
        "GOODSEYE_TRUST_PROXY",
        "GOODSEYE_ALLOWED_ORIGINS",
        "GOODSEYE_SESSION_TTL_HOURS",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    ):
        monkeypatch.delenv(name, raising=False)

    from goodseye import crypto, db
    from goodseye.core import engine, jobs
    from goodseye.modules.osint import nik
    from goodseye.plugins import loader

    crypto._KEY_CACHE.clear()
    nik._WILAYAH_CACHE = None
    loader.reset_store()
    jobs.manager._jobs.clear()
    jobs.manager._subs.clear()
    jobs.manager._global_subs.clear()
    jobs.manager._sem = None
    db.init_db()
    engine.configure_engine()
    yield home
    loader.reset_store()
    crypto._KEY_CACHE.clear()
    nik._WILAYAH_CACHE = None
    jobs.manager._jobs.clear()
    jobs.manager._sem = None


@pytest.fixture
def web():
    from fastapi.testclient import TestClient

    from goodseye.web.app import create_app

    with TestClient(create_app()) as client:
        yield client


def extract_login_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "csrf_token tidak ditemukan di halaman login"
    return m.group(1)


def extract_pending(html: str) -> str:
    m = re.search(r'name="pending"\s+value="([^"]+)"', html)
    assert m, "pending token tidak ditemukan di halaman 2FA"
    return m.group(1)


def form_login(client, username: str, password: str, next_url: str = "/"):
    page = client.get("/login")
    assert page.status_code == 200
    csrf = extract_login_csrf(page.text)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf, "next": next_url},
        follow_redirects=False,
    )


@pytest.fixture
def auth_client(web):
    from goodseye import auth

    uid = auth.create_user("geng", "SuperSecurePass123!")
    resp = form_login(web, "geng", "SuperSecurePass123!")
    assert resp.status_code == 303
    boot = web.get("/api/bootstrap")
    assert boot.status_code == 200, boot.text
    return {
        "client": web,
        "user_id": uid,
        "username": "geng",
        "password": "SuperSecurePass123!",
        "csrf": boot.json()["csrf_token"],
    }
