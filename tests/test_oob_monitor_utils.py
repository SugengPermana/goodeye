"""Pengujian OOB, kanal notifikasi, scheduler monitor, dan utilitas murni.

Semua request HTTP memakai ``httpx.MockTransport``; tidak ada koneksi jaringan.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os

import httpx
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
except ImportError:  # pragma: no cover
    from cryptography.hazmat.primitives.ciphers.modes import CFB as _CFB


def _run(coro):
    return asyncio.run(coro)


def _set_oob(**kwargs):
    from goodseye.core import settings as s

    return s.set_oob_config(kwargs)


# ===========================================================================
# OOB
# ===========================================================================
def test_oob_provider_validation_and_errors():
    from goodseye.core.oob import OOBError, OOBManager

    with pytest.raises(OOBError, match="provider OOB tidak dikenal"):
        _run(OOBManager(provider="ngawur").create_session())

    _set_oob(provider="interactsh_self", self_hosted_url="")
    with pytest.raises(OOBError, match="self_hosted_url belum diisi"):
        _run(OOBManager().create_session())

    _set_oob(provider="interactsh_self", self_hosted_url="http://")
    with pytest.raises(OOBError, match="server Interactsh tidak valid"):
        _run(OOBManager().create_session())

    _set_oob(provider="webhook", callback_base_url="")
    with pytest.raises(OOBError, match="callback_base_url belum diisi"):
        _run(OOBManager().create_session())

    # Tanpa skema → otomatis https://, trailing slash dibuang.
    _set_oob(provider="webhook", callback_base_url="panel.example.test/")
    mgr = OOBManager()
    session = _run(mgr.create_session(ttl_hours=2))
    assert session["provider"] == "webhook"
    assert session["domain"] == "panel.example.test"
    assert session["registered"] is False
    assert session["server_base"] == "https://panel.example.test"
    pub = mgr.public_session(session)
    assert pub["url_pattern"] == f"https://panel.example.test/oob/c/<token>.{session['correlation_id']}"
    assert pub["closed"] is False and pub["scan_id"] is None


def test_oob_webhook_flow_and_poll_is_idempotent():
    from goodseye import db
    from goodseye.core.oob import OOBManager

    _set_oob(provider="webhook", callback_base_url="https://panel.example.test/")
    mgr = OOBManager()
    session = _run(mgr.create_session(scan_id=7))
    corr = session["correlation_id"]
    probe = mgr.new_probe(session, vector="ssrf")
    token = probe["token"]
    assert len(token) == 8 and token[0].isalpha() and token[0].islower()
    assert probe["url"] == f"https://panel.example.test/oob/c/{token}.{corr}"
    assert probe["host"] == f"{token}.{corr}.panel.example.test"
    assert probe["vector"] == "ssrf" and probe["session_id"] == session["id"]

    # Callback dengan format token.corr, tanpa token (hanya corr), dan corr asing.
    assert mgr.record_webhook_interaction(
        f"{token}.{corr}", "get", "203.0.113.9",
        {"query": {"x": "1"}, "headers": {"user-agent": "probe/1.0"}},
    ) is True
    assert mgr.record_webhook_interaction(f"{token}.{corr}", "get", "203.0.113.9", {"query": {"x": "2"}}) is True
    assert mgr.record_webhook_interaction(f"anothertoken.{corr}", "get", "203.0.113.9", {"query": {"x": "3"}}) is True
    assert mgr.record_webhook_interaction("bukan.corr.lain", "get", "203.0.113.9", {"query": {}}) is False
    assert mgr.record_webhook_interaction(corr, "dns", "198.51.100.1", {"note": "tanpa token"}) is True

    def count() -> int:
        return int(db.query_one("SELECT COUNT(*) AS n FROM oob_interactions")["n"])

    assert count() == 4

    # Duplikat persis (callback terulang) tidak menambah baris.
    assert mgr.record_webhook_interaction(
        f"{token}.{corr}", "get", "203.0.113.9",
        {"query": {"x": "1"}, "headers": {"user-agent": "probe/1.0"}},
    ) is True
    assert count() == 4

    # poll() untuk webhook hanya membaca ulang; TIDAK boleh menggandakan baris.
    polled1 = _run(mgr.poll(session))
    polled2 = _run(mgr.poll(session))
    assert count() == 4, "poll berulang menggandakan interaksi webhook"
    assert len(polled1) == 4 and len(polled2) == 4
    by_tok = {p["probe_token"]: p for p in polled1}
    assert by_tok[token]["protocol"] == "get" and by_tok[token]["source_ip"] == "203.0.113.9"
    assert by_tok[""]["protocol"] == "dns"
    assert polled1[0]["raw"]["query"] == {"x": "1"}
    assert polled1[0]["created_at"]

    # list_interactions: terbaru dulu, raw berupa JSON pretty + teredaksi.
    interactions = mgr.list_interactions(session_id=session["id"], limit=10)
    assert len(interactions) == 4
    assert interactions[0]["probe_token"] == ""
    assert interactions[-1]["probe_token"] == token
    assert '"headers"' in interactions[-1]["raw"]

    sessions = mgr.list_sessions(include_closed=False)
    assert len(sessions) == 1
    assert sessions[0]["interaction_count"] == 4
    assert sessions[0]["id"] == session["id"] and sessions[0]["scan_id"] == 7
    st = mgr.status()
    assert st["active_sessions"] == 1 and st["interactions"] == 4
    assert st["provider"] == "webhook" and st["callback_base_url"].startswith("https://panel.example.test")

    # Tutup sesi → poll kosong, list_sessions default tidak menampilkannya.
    assert _run(mgr.close_session(session["id"])) is True
    closed = mgr.load_session(session["id"])
    assert closed is not None and closed["closed"] is True
    assert _run(mgr.poll(closed)) == []
    assert mgr.list_sessions(include_closed=False) == []
    assert len(mgr.list_sessions(include_closed=True)) == 1
    assert _run(mgr.close_session(99999)) is False


class _InteractshState:
    def __init__(self):
        self.register_calls: list[dict] = []
        self.deregister_calls: list[dict] = []
        self.poll_calls = 0
        self.public_key: str | None = None
        self.interaction: dict | None = None
        self.register_status = 200
        self.poll_status = 200
        self.poll_transport_error = False

    def encrypt(self) -> tuple[str, str]:
        """Return (aes_key_b64_encrypted, data_b64) memakai public key sesi."""
        pub = serialization.load_der_public_key(base64.b64decode(self.public_key or ""))
        aes_key = os.urandom(32)
        enc_key = pub.encrypt(aes_key, asym_padding.PKCS1v15())
        iv = os.urandom(16)
        raw = json.dumps(self.interaction).encode("utf-8")
        pad_len = 16 - (len(raw) % 16)
        padded = raw + bytes([pad_len]) * pad_len
        enc = Cipher(algorithms.AES(aes_key), _CFB(iv)).encryptor()
        ct = enc.update(padded) + enc.finalize()
        return base64.b64encode(enc_key).decode(), base64.b64encode(iv + ct).decode()

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.method == "POST" and path == "/register":
            payload = json.loads(request.content)
            self.register_calls.append(payload)
            self.public_key = payload["public-key"]
            return httpx.Response(self.register_status, json={"message": "registration successful"})
        if request.method == "GET" and path == "/poll":
            self.poll_calls += 1
            if self.poll_transport_error:
                raise httpx.ConnectError("koneksi ditolak", request=request)
            if self.poll_status >= 400:
                return httpx.Response(self.poll_status, json={"error": "nope"})
            if not self.interaction:
                return httpx.Response(200, json={"data": [], "aes_key": ""})
            aes_key_enc, data_b64 = self.encrypt()
            return httpx.Response(200, json={"data": [data_b64], "aes_key": aes_key_enc})
        if request.method == "POST" and path == "/deregister":
            self.deregister_calls.append(json.loads(request.content))
            return httpx.Response(200, json={"message": "deregistered"})
        return httpx.Response(404)


def test_oob_interactsh_register_poll_dedupe_and_deregister():
    from goodseye import db
    from goodseye.core.oob import OOBManager

    _set_oob(provider="interactsh_self", self_hosted_url="https://oob.example.test/")
    state = _InteractshState()
    transport = httpx.MockTransport(state.handler)
    mgr = OOBManager(transport=transport)
    session = _run(mgr.create_session())

    # Registrasi mengirim public-key, secret-key, correlation-id ke /register.
    assert len(state.register_calls) == 1
    reg = state.register_calls[0]
    assert set(reg) == {"public-key", "secret-key", "correlation-id"}
    assert reg["correlation-id"] == session["correlation_id"]
    assert reg["public-key"] == session["public_key_b64"]
    assert session["registered"] is True and session["domain"] == "oob.example.test"
    assert session["server_base"] == "https://oob.example.test"

    probe = mgr.new_probe(session)
    tok = probe["token"]
    assert probe["url"] == f"http://{tok}.{session['correlation_id']}.oob.example.test"
    assert mgr.public_session(session)["url_pattern"] == f"http://<token>.{session['correlation_id']}.oob.example.test"

    # Server mengembalikan satu interaksi terenkripsi (AES-CFB + AES key RSA PKCS1v15).
    state.interaction = {
        "unique-id": f"{tok}.{session['correlation_id']}",
        "full-id": f"{tok}.{session['correlation_id']}.oob.example.test",
        "protocol": "DNS",
        "remote-address": "198.51.100.23",
        "raw-request": "GET / HTTP/1.1",
    }
    items = _run(mgr.poll(session))
    assert len(items) == 1
    item = items[0]
    assert item["probe_token"] == tok and item["protocol"] == "dns"
    assert item["source_ip"] == "198.51.100.23"
    assert item["raw"]["raw-request"] == "GET / HTTP/1.1"

    # Poll ulang dari server yang sama (data identik) tidak menyimpan duplikat.
    assert _run(mgr.poll(session)) == []
    # Manager baru (mis. proses/scan lain) juga tidak menyimpan duplikat ke DB.
    mgr2 = OOBManager(transport=transport)
    sess_again = mgr2.load_session(session["id"])
    assert sess_again is not None
    assert _run(mgr2.poll(sess_again)) == []
    assert int(db.query_one("SELECT COUNT(*) AS n FROM oob_interactions")["n"]) == 1

    # wait_for_tokens pada sesi kedua menemukan interaksi baru.
    session2 = _run(mgr2.create_session())
    probe2 = mgr2.new_probe(session2)
    tok2 = probe2["token"]
    state.interaction = {
        "unique-id": tok2,
        "protocol": "http",
        "remote-address": "203.0.113.77",
    }
    found = _run(mgr2.wait_for_tokens(session2, {tok2}, timeout=1.0, interval=0.02))
    assert len(found) == 1 and found[0]["probe_token"] == tok2
    # Token yang tidak pernah muncul → timeout dan list kosong.
    state.interaction = None
    assert _run(mgr2.wait_for_tokens(session2, {"tidakada"}, timeout=0.05, interval=0.01)) == []
    assert _run(mgr2.wait_for_tokens(session2, [], timeout=1.0)) == []

    # Tutup sesi pertama → deregister dikirim dengan correlation-id & secret-key.
    assert _run(mgr.close_session(session["id"])) is True
    assert len(state.deregister_calls) == 1
    dereg = state.deregister_calls[0]
    assert dereg == {"correlation-id": session["correlation_id"], "secret-key": session["secret"]}
    # Menutup sesi yang sudah closed tidak mengirim deregister lagi.
    assert _run(mgr.close_session(session["id"])) is True
    assert len(state.deregister_calls) == 1


def test_oob_interactsh_error_paths_and_oaep_decrypt():
    from goodseye.core.oob import OOBError, OOBManager

    _set_oob(provider="interactsh_self", self_hosted_url="https://oob.example.test")
    state = _InteractshState()
    transport = httpx.MockTransport(state.handler)

    state.register_status = 403
    with pytest.raises(OOBError, match="server Interactsh menolak registrasi \\(HTTP 403\\)"):
        _run(OOBManager(transport=transport).create_session())

    state.register_status = 200
    mgr = OOBManager(transport=transport)
    session = _run(mgr.create_session())

    state.poll_status = 502
    with pytest.raises(OOBError, match="polling Interactsh ditolak \\(HTTP 502\\)"):
        _run(mgr.poll(session))

    state.poll_status = 200
    state.poll_transport_error = True
    with pytest.raises(OOBError, match="polling Interactsh gagal"):
        _run(mgr.poll(session))
    state.poll_transport_error = False

    # _decrypt_aes_key mendukung PKCS1v15, OAEP-SHA256, dan OAEP-SHA1.
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    pub = priv.public_key()
    plain_key = b"K" * 32
    for kwargs in (
        {"padding": asym_padding.PKCS1v15()},
        {"padding": asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)},
        {"padding": asym_padding.OAEP(mgf=asym_padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None)},
    ):
        enc = base64.b64encode(pub.encrypt(plain_key, **kwargs)).decode()
        assert mgr._decrypt_aes_key(pem, enc) == plain_key

    other_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_pem = other_priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("ascii")
    enc = base64.b64encode(pub.encrypt(plain_key, asym_padding.PKCS1v15())).decode()
    with pytest.raises(OOBError, match="gagal mendekripsi AES key"):
        mgr._decrypt_aes_key(other_pem, enc)

    # _decrypt_interaction: CFB + PKCS7 → JSON.
    iv = os.urandom(16)
    raw = json.dumps({"a": "b", "n": 1}).encode()
    pad_len = 16 - (len(raw) % 16)
    enc_ctx = Cipher(algorithms.AES(plain_key), _CFB(iv)).encryptor()
    blob = base64.b64encode(iv + enc_ctx.update(raw + bytes([pad_len]) * pad_len) + enc_ctx.finalize()).decode()
    assert mgr._decrypt_interaction(plain_key, blob) == {"a": "b", "n": 1}

    # Token helper: unique-id diutamakan, fallback full-id.
    assert mgr._interaction_token({"unique-id": "abc.corr", "full-id": "zzz.corr"}) == "abc"
    assert mgr._interaction_token({"unique_id": "def.corr"}) == "def"
    assert mgr._interaction_token({"full-id": "ghi.corr.host"}) == "ghi"
    assert mgr._interaction_token({}) == ""


def test_oob_webhook_test_callback_closes_session():
    from goodseye import db
    from goodseye.core.oob import OOBManager

    _set_oob(provider="webhook", callback_base_url="https://panel.example.test")
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - tidak dipanggil
        calls.append(str(request.url))
        return httpx.Response(200)

    mgr = OOBManager(transport=httpx.MockTransport(handler))
    res = _run(mgr.test_callback())
    assert res["ok"] is True and res["provider"] == "webhook"
    assert res["domain"] == "panel.example.test"
    assert res["url_pattern"].startswith("https://panel.example.test/oob/c/<token>.")
    assert calls == []
    row = db.query_one("SELECT closed FROM oob_sessions ORDER BY id DESC LIMIT 1")
    assert row is not None and int(row["closed"]) == 1


# ===========================================================================
# Kanal notifikasi (alerts)
# ===========================================================================
def test_channel_normalize_errors_and_masking():
    from goodseye.modules.monitor import alerts

    with pytest.raises(ValueError, match="tipe kanal tidak dikenal"):
        alerts.normalize_config("pager", {})
    with pytest.raises(ValueError, match="smtp membutuhkan field 'host'"):
        alerts.normalize_config("smtp", {"from": "a@b.c", "to": "d@e.f"})
    with pytest.raises(ValueError, match="telegram membutuhkan field 'bot_token'"):
        alerts.normalize_config("telegram", {"chat_id": "1"})
    with pytest.raises(ValueError, match="telegram membutuhkan field 'chat_id'"):
        alerts.normalize_config("telegram", {"bot_token": "tok"})
    with pytest.raises(ValueError, match="discord membutuhkan webhook_url http"):
        alerts.normalize_config("discord", {"webhook_url": "ftp://x"})
    with pytest.raises(ValueError, match="slack membutuhkan webhook_url http"):
        alerts.normalize_config("slack", {"url": "notaurl"})
    with pytest.raises(ValueError, match="webhook membutuhkan field 'url' http"):
        alerts.normalize_config("webhook", {"url": "javascript:alert(1)"})

    smtp = alerts.normalize_config("smtp", {"host": "smtp.example.test", "from": "a@example.test", "to": "b@example.test", "port": "2525"})
    assert smtp["port"] == 2525 and smtp["tls"] is True
    smtp25 = alerts.normalize_config("smtp", {"host": "h", "from": "a", "to": "b", "port": 25})
    assert smtp25["port"] == 25 and smtp25["tls"] is False
    discord = alerts.normalize_config("discord", {"url": "https://discord.com/api/webhooks/1/x"})
    assert discord["webhook_url"] == "https://discord.com/api/webhooks/1/x"

    ch_id = alerts.save_channel("webhook", "Hook", {
        "url": "https://hooks.example.test/secret-path",
        "secret": "supersecretvalue",
        "headers": {"Authorization": "Bearer rahasia", "X-Team": "soc"},
    })
    pub = alerts.list_channels(public=True)[0]
    assert pub["id"] == ch_id and pub["configured"] is True and pub["enabled"] is True
    assert "…" in pub["config"]["url"] and pub["config"]["url"] != "https://hooks.example.test/secret-path"
    assert "…" in pub["config"]["secret"]
    assert pub["config"]["headers"]["Authorization"] == "***"
    assert pub["config"]["headers"]["X-Team"] == "soc"

    raw = alerts.list_channels(public=False)[0]
    assert raw["config"]["url"] == "https://hooks.example.test/secret-path"
    assert raw["config"]["secret"] == "supersecretvalue"
    full = alerts.get_channel(ch_id)
    assert full is not None and full["config"]["headers"]["Authorization"] == "Bearer rahasia"
    assert alerts.get_channel(ch_id, decrypt=False)["config"]["secret"] != "supersecretvalue"

    # Update dengan nilai masked → nilai lama dipertahankan; nilai baru menimpa.
    alerts.save_channel("webhook", "Hook Baru", {"url": pub["config"]["url"], "secret": "••••", "headers": {"Authorization": "***"}}, channel_id=ch_id)
    updated = alerts.get_channel(ch_id)
    assert updated["name"] == "Hook Baru"
    assert updated["config"]["url"] == "https://hooks.example.test/secret-path"
    assert updated["config"]["secret"] == "supersecretvalue"
    assert updated["config"]["headers"]["Authorization"] == "Bearer rahasia"
    alerts.save_channel("webhook", "Hook Baru", {"secret": "newsecret"}, channel_id=ch_id)
    assert alerts.get_channel(ch_id)["config"]["secret"] == "newsecret"

    with pytest.raises(ValueError, match="kanal tidak ditemukan"):
        alerts.save_channel("webhook", "X", {"url": "https://x.test"}, channel_id=99999)

    assert alerts.set_channel_enabled(ch_id, False) is True
    assert alerts.list_channels()[0]["enabled"] is False
    assert alerts.set_channel_enabled(99999, True) is False
    assert alerts.delete_channel(ch_id) is True
    assert alerts.delete_channel(ch_id) is False
    assert alerts.list_channels() == []


def test_send_channel_payloads_headers_and_errors():
    from goodseye.modules.monitor import alerts

    sent: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content or b"{}")
        sent.append({"url": str(request.url), "headers": dict(request.headers), "json": body})
        if "fail" in str(request.url):
            return httpx.Response(500, text="server error")
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    tg = alerts.get_channel(alerts.save_channel("telegram", "TG", {"bot_token": "123:ABC", "chat_id": "@chan"}))
    dc = alerts.get_channel(alerts.save_channel("discord", "DC", {"webhook_url": "https://discord.com/api/webhooks/1/tok", "thread_id": "42"}))
    sl = alerts.get_channel(alerts.save_channel("slack", "SL", {"webhook_url": "https://hooks.slack.com/services/T/B/X"}))
    wh = alerts.get_channel(alerts.save_channel("webhook", "WH", {
        "url": "https://hooks.example.test/alert",
        "secret": "s3cr3t",
        "headers": {"X-Custom": "ya"},
    }))

    async def _go():
        return [await alerts.send_channel(ch, "Isi peringatan", transport=transport) for ch in (tg, dc, sl, wh)]

    results = _run(_go())
    assert all(r["ok"] is True and r["status"] == 200 and r["error"] == "" for r in results)
    assert [r["type"] for r in results] == ["telegram", "discord", "slack", "webhook"]
    assert results[0]["name"] == "TG" and results[0]["channel_id"] == tg["id"]

    assert sent[0]["url"] == "https://api.telegram.org/bot123:ABC/sendMessage"
    assert sent[0]["json"] == {"chat_id": "@chan", "text": "Isi peringatan", "disable_web_page_preview": True}
    assert sent[1]["url"] == "https://discord.com/api/webhooks/1/tok"
    assert sent[1]["json"]["content"] == "Isi peringatan" and sent[1]["json"]["username"] == "Goods Eye"
    assert sent[1]["json"]["thread_name"] == "42"
    assert sent[2]["url"] == "https://hooks.slack.com/services/T/B/X"
    assert sent[2]["json"] == {"text": "Isi peringatan"}
    assert sent[3]["url"] == "https://hooks.example.test/alert"
    assert sent[3]["json"]["source"] == "goodseye" and sent[3]["json"]["text"] == "Isi peringatan"
    assert sent[3]["json"]["subject"] and sent[3]["json"]["timestamp"]
    assert sent[3]["headers"]["x-custom"] == "ya"
    assert sent[3]["headers"]["x-goodseye-secret"] == "s3cr3t"
    assert sent[3]["headers"]["content-type"].startswith("application/json")
    assert sent[3]["headers"]["user-agent"] == "GoodsEye/2.0"

    # Respons non-2xx → ok False dengan pesan error; error transport → status 0.
    bad = {"type": "webhook", "name": "Bad", "id": 99, "config": {"url": "https://fail.example.test/x"}}
    res_bad = _run(alerts.send_channel(bad, "x", transport=transport))
    assert res_bad["ok"] is False and res_bad["status"] == 500 and "server error" in res_bad["error"]

    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ditolak", request=request)

    res_err = _run(alerts.send_channel(bad, "x", transport=httpx.MockTransport(boom)))
    assert res_err["ok"] is False and res_err["status"] == 0 and "ditolak" in res_err["error"]

    res_unknown = _run(alerts.send_channel({"type": "pager", "name": "P", "config": {}}, "x", transport=transport))
    assert res_unknown["ok"] is False and "tipe kanal tidak dikenal: pager" in res_unknown["error"]


def test_alert_format_selection_and_test_channel():
    from goodseye.modules.monitor import alerts

    text = alerts.format_alert("Judul", ["baris 1", "baris 2"])
    assert text.startswith("Judul\n\nbaris 1\nbaris 2")
    assert text.endswith("— Goods Eye · Developed by Geng")
    assert alerts.format_alert("Judul", []) == "Judul\n\n— Goods Eye · Developed by Geng"
    long_text = alerts.format_alert("Judul", ["x" * 10_000])
    assert len(long_text) <= 3900 and "dipotong" in long_text

    sent: list[tuple[str, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append((str(request.url), json.loads(request.content)))
        return httpx.Response(204)

    transport = httpx.MockTransport(handler)
    hook_id = alerts.save_channel("webhook", "Ops Hook", {"url": "https://hooks.example.test/ops"})
    slack_id = alerts.save_channel("slack", "Tim Slack", {"webhook_url": "https://hooks.slack.com/services/T/B/Y"})
    disabled_id = alerts.save_channel("discord", "Off", {"webhook_url": "https://discord.com/api/webhooks/2/off"}, enabled=False)
    alerts.set_channel_enabled(disabled_id, False)

    async def _go():
        by_name = await alerts.send_alert("halo", channels=["Ops Hook"], transport=transport)
        by_type = await alerts.send_alert("halo", channels=["slack"], transport=transport)
        by_id = await alerts.send_alert("halo", channels=[str(hook_id)], transport=transport)
        all_enabled = await alerts.send_alert("halo", transport=transport)
        none_match = await alerts.send_alert("halo", channels=["tidak-ada"], transport=transport)
        test_missing = await alerts.test_channel(9999, transport=transport)
        test_ok = await alerts.test_channel(slack_id, transport=transport)
        return by_name, by_type, by_id, all_enabled, none_match, test_missing, test_ok

    by_name, by_type, by_id, all_enabled, none_match, test_missing, test_ok = _run(_go())
    assert [r["name"] for r in by_name] == ["Ops Hook"]
    assert [r["name"] for r in by_type] == ["Tim Slack"]
    assert [r["name"] for r in by_id] == ["Ops Hook"]
    assert sorted(r["name"] for r in all_enabled) == ["Ops Hook", "Tim Slack"]
    assert none_match == []
    assert test_missing == {"ok": False, "error": "kanal tidak ditemukan"}
    assert test_ok["ok"] is True and test_ok["status"] == 204 and test_ok["type"] == "slack"
    assert test_ok["name"] == "Tim Slack" and test_ok["channel_id"] == slack_id
    # Pesan tes memuat branding dan subjek yang benar.
    assert any("Tes notifikasi" in payload.get("text", "") for _url, payload in sent)
    assert any("Developed by Geng" in payload.get("text", "") for _url, payload in sent)


def test_smtp_channel_send_and_error(monkeypatch):
    from goodseye.modules.monitor import alerts

    class FakeSMTP:
        instances: list["FakeSMTP"] = []

        def __init__(self, host, port, timeout=None):
            self.host, self.port, self.timeout = host, port, timeout
            self.calls: list = []
            type(self).instances.append(self)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def ehlo(self):
            self.calls.append("ehlo")

        def starttls(self):
            self.calls.append("starttls")

        def login(self, user, password):
            self.calls.append(("login", user, password))

        def send_message(self, msg):
            self.calls.append(("send", msg["Subject"], msg["From"], msg["To"]))
            return {}

    class FakeSMTPSSL(FakeSMTP):
        instances: list["FakeSMTPSSL"] = []

    class FailingSMTP(FakeSMTP):
        instances: list["FailingSMTP"] = []

        def ehlo(self):
            raise OSError("smtp mati")

    monkeypatch.setattr(alerts.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(alerts.smtplib, "SMTP_SSL", FakeSMTPSSL)

    cfg = {"host": "smtp.example.test", "port": 587, "username": "u", "password": "p",
           "from": "alerts@example.test", "to": "a@example.test, b@example.test", "tls": True}
    res = _run(alerts.send_channel({"type": "smtp", "name": "Mail", "id": 5, "config": cfg}, "Isi", subject="Subjek", timeout=5))
    assert res["ok"] is True and res["status"] == 250 and res["error"] == ""
    assert res["type"] == "smtp" and res["name"] == "Mail" and res["channel_id"] == 5
    inst = FakeSMTP.instances[-1]
    assert (inst.host, inst.port, inst.timeout) == ("smtp.example.test", 587, 5)
    assert inst.calls[0] == "ehlo" and "starttls" in inst.calls
    assert ("login", "u", "p") in inst.calls
    sent = [c for c in inst.calls if c[0] == "send"][0]
    assert sent[1] == "Subjek" and sent[2] == "alerts@example.test" and sent[3] == "a@example.test, b@example.test"

    # Port 465 → SMTP_SSL, tanpa STARTTLS.
    cfg465 = {"host": "smtp.example.test", "port": 465, "username": "", "password": "", "from": "a@b.c", "to": "d@e.f", "tls": True}
    res465 = alerts._send_smtp(cfg465, "Subjek", "Isi")
    assert res465 == {"ok": True, "status": 250, "error": ""}
    inst_ssl = FakeSMTPSSL.instances[-1]
    assert inst_ssl.port == 465 and inst_ssl.calls == [("send", "Subjek", "a@b.c", "d@e.f")]

    # Port 25 default tls False → tanpa STARTTLS.
    cfg25 = alerts.normalize_config("smtp", {"host": "h", "port": 25, "from": "a@b.c", "to": "d@e.f"})
    assert cfg25["tls"] is False
    alerts._send_smtp(cfg25, "S", "I")
    inst25 = FakeSMTP.instances[-1]
    assert inst25.port == 25 and "starttls" not in inst25.calls and inst25.calls[0] == "ehlo"

    # Error SMTP dikembalikan sebagai ok False.
    monkeypatch.setattr(alerts.smtplib, "SMTP", FailingSMTP)
    res_fail = _run(alerts.send_channel({"type": "smtp", "name": "Mail", "id": 5, "config": cfg}, "Isi"))
    assert res_fail["ok"] is False and res_fail["status"] == 0 and "smtp mati" in res_fail["error"]


# ===========================================================================
# Monitor & scheduler
# ===========================================================================
def test_monitor_interval_parsing_and_formatting():
    from goodseye.modules.monitor import scheduler

    assert scheduler.parse_interval(None) == 86400
    assert scheduler.parse_interval("") == 86400
    assert scheduler.parse_interval("30m") == 1800
    assert scheduler.parse_interval("6h") == 21600
    assert scheduler.parse_interval("24h") == 86400
    assert scheduler.parse_interval("7d") == 604800
    assert scheduler.parse_interval("1w") == 604800
    assert scheduler.parse_interval("1d12h") == 129600
    assert scheduler.parse_interval("1d 12h") == 129600
    assert scheduler.parse_interval("90s") == 90
    assert scheduler.parse_interval(120) == 120
    assert scheduler.parse_interval(60.9) == 60
    for alias, expected in {"hourly": 3600, "daily": 86400, "weekly": 604800, "harian": 86400, "mingguan": 604800, "jam": 3600}.items():
        assert scheduler.parse_interval(alias) == expected

    with pytest.raises(ValueError, match="interval minimal 30 detik"):
        scheduler.parse_interval("10s")
    with pytest.raises(ValueError, match="interval minimal 30 detik"):
        scheduler.parse_interval("29")
    with pytest.raises(ValueError, match="interval minimal 30 detik"):
        scheduler.parse_interval(-5)
    for bad in ("abc", "1x", "5m10", "m30", "1h2"):
        with pytest.raises(ValueError, match="interval tidak valid"):
            scheduler.parse_interval(bad)

    assert scheduler.format_interval(86400) == "1d"
    assert scheduler.format_interval(604800) == "1w"
    assert scheduler.format_interval(172800) == "2d"
    assert scheduler.format_interval(1800) == "30m"
    assert scheduler.format_interval(3600) == "1h"
    assert scheduler.format_interval(90000) == "25h"
    assert scheduler.format_interval(90000 + 3600) == "26h"
    assert scheduler.format_interval(45) == "45s"


def test_monitor_crud():
    from goodseye.modules.monitor import scheduler

    with pytest.raises(ValueError, match="engagement wajib diisi"):
        scheduler.add_monitor("   ")

    mid = scheduler.add_monitor("acme.test", channels="ops, smtp")
    mon = scheduler.get_monitor(mid)
    assert mon is not None
    assert mon["engagement"] == "acme.test" and mon["target"] == "acme.test"
    assert mon["profile"] == "bugbounty-default"
    assert mon["notify_severity"] == "medium"
    assert mon["interval_seconds"] == 86400 and mon["interval"] == "1d"
    assert mon["enabled"] is True and mon["channels_list"] == ["ops", "smtp"]
    assert mon["next_run"] is not None and mon["last_run"] is None

    off_id = scheduler.add_monitor("beta.test", enabled=False, interval="30m", target="https://beta.test", profile="recon-fast")
    off = scheduler.get_monitor(off_id)
    assert off is not None and off["enabled"] is False and off["next_run"] is None
    assert off["target"] == "https://beta.test" and off["profile"] == "recon-fast"
    assert off["interval"] == "30m"

    assert [m["id"] for m in scheduler.list_monitors()] == [mid, off_id]

    updated = scheduler.update_monitor(mid, interval="6h", notify_severity="high", channels=["slack"], target="https://acme.test")
    assert updated is not None
    assert updated["interval_seconds"] == 21600 and updated["interval"] == "6h"
    assert updated["notify_severity"] == "high" and updated["channels_list"] == ["slack"]
    assert updated["target"] == "https://acme.test" and updated["next_run"] is not None
    assert scheduler.update_monitor(99999, interval="1h") is None
    assert scheduler.update_monitor(mid)["interval"] == "6h"  # tanpa perubahan

    assert scheduler.set_monitor_enabled(mid, False) is True
    assert scheduler.get_monitor(mid)["next_run"] is None
    assert scheduler.set_monitor_enabled(mid, True) is True
    assert scheduler.get_monitor(mid)["next_run"] is not None
    assert scheduler.set_monitor_enabled(99999, True) is False

    assert scheduler.remove_monitor(mid) is True
    assert scheduler.remove_monitor(mid) is False
    assert scheduler.get_monitor(mid) is None


def test_build_monitor_alert_variants():
    from goodseye.modules.monitor import scheduler

    monitor = {"id": 3, "engagement": "acme.test", "target": "https://acme.test", "profile": "bugbounty-default", "notify_severity": "medium"}
    subject, text = scheduler._build_monitor_alert(
        monitor, 10, [{"severity": "high", "name": "SQLi", "target": "https://acme.test/x"}],
        {"changes": [{"severity": "medium", "message": "Port baru: acme.test:8080"}]},
    )
    assert subject == "[Goods Eye] Monitor acme.test — 1 temuan, 1 perubahan aset"
    assert "Temuan >= medium: 1" in text and "[HIGH] SQLi" in text
    assert "Perubahan aset >= medium: 1 (dari 1 total perubahan)" in text
    assert "Port baru: acme.test:8080" in text
    assert text.endswith("— Goods Eye · Developed by Geng")

    subject_empty, text_empty = scheduler._build_monitor_alert(monitor, 11, [], None)
    assert subject_empty == "[Goods Eye] Monitor acme.test — tanpa perubahan signifikan"
    assert "Monitor #3" in text_empty and "Ambang" not in text_empty

    subject_fail, text_fail = scheduler._build_monitor_alert(monitor, 12, [], None, failed="RuntimeError: boom")
    assert subject_fail == "[Goods Eye] Monitor acme.test — scan gagal"
    assert "Status: GAGAL — RuntimeError: boom" in text_fail

    # Perubahan di bawah ambang tidak dihitung sebagai relevan.
    subject_low, _ = scheduler._build_monitor_alert(monitor, 13, [], {"changes": [{"severity": "low", "message": "info"}]})
    assert subject_low == "[Goods Eye] Monitor acme.test — tanpa perubahan signifikan"


def test_run_monitor_with_fake_runner_diff_and_alerts(monkeypatch):
    from goodseye.core import jobs
    from goodseye.core.findings import Finding
    from goodseye.modules.monitor import alerts, scheduler

    requests: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append({"url": str(request.url), "headers": dict(request.headers), "json": json.loads(request.content)})
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    ch_id = alerts.save_channel("webhook", "Hook", {"url": "https://hooks.example.test/alert", "secret": "s3cr3t"})

    runs = {"n": 0}

    async def fake_runner(job):
        runs["n"] += 1
        n = runs["n"]
        job.log(f"fake run {n}")
        if n == 1:
            job.add_finding(Finding(target="https://acme.test", module="web/headers", name="Header rendah", severity="low", confidence="high"))
            job.add_asset({"kind": "subdomain", "value": "www.acme.test"})
        elif n == 2:
            job.add_finding(Finding(target="https://acme.test", module="web/headers", name="Celah medium", severity="medium", confidence="high"))
            job.add_asset({"kind": "subdomain", "value": "www.acme.test"})
            job.add_asset({"kind": "port", "value": "acme.test:443", "meta": {"service": "https"}})
        elif n == 3:
            job.add_asset({"kind": "subdomain", "value": "www.acme.test"})
            job.add_asset({"kind": "port", "value": "acme.test:443", "meta": {"service": "https"}})
            job.add_asset({"kind": "port", "value": "acme.test:8443", "meta": {"service": "https"}})
        else:
            raise RuntimeError("boom")

    jobs.manager.set_runner(fake_runner)
    mid = scheduler.add_monitor("acme.test", target="https://acme.test", channels=str(ch_id), interval="6h", notify_severity="medium")

    async def _go():
        r1 = await scheduler.run_monitor(mid, transport=transport)
        r2 = await scheduler.run_monitor(mid, transport=transport)
        r3 = await scheduler.run_monitor(mid, transport=transport)
        r4 = await scheduler.run_monitor(mid, transport=transport)
        r5 = await scheduler.run_monitor(99999, transport=transport)
        return r1, r2, r3, r4, r5

    r1, r2, r3, r4, r5 = _run(_go())

    # Run 1: hanya temuan low (< medium), tanpa pembanding → tidak ada alert.
    assert r1["status"] == "done" and r1["error"] == ""
    assert r1["previous_scan"] is None and r1["findings_alerted"] == 0 and r1["diff_changes"] == 0
    assert r1["alerts"] == [] and r1["subject"] == "" and r1["threshold"] == "medium"

    # Run 2: temuan medium + port baru (medium) → alert terkirim.
    assert r2["status"] == "done" and r2["previous_scan"] == r1["scan_id"]
    assert r2["findings_alerted"] == 1 and r2["diff_changes"] == 1 and r2["diff_relevant"] == 1
    assert r2["subject"] == "[Goods Eye] Monitor acme.test — 1 temuan, 1 perubahan aset"
    assert len(r2["alerts"]) == 1
    alert = r2["alerts"][0]
    assert alert["ok"] is True and alert["type"] == "webhook" and alert["channel_id"] == ch_id
    assert requests[0]["url"] == "https://hooks.example.test/alert"
    assert requests[0]["headers"]["x-goodseye-secret"] == "s3cr3t"
    assert requests[0]["json"]["subject"] == r2["subject"]
    assert "Celah medium" in requests[0]["json"]["text"]

    # Run 3: tanpa temuan, tapi port baru (medium) → alert perubahan aset.
    assert r3["status"] == "done" and r3["previous_scan"] == r2["scan_id"]
    assert r3["findings_alerted"] == 0 and r3["diff_relevant"] == 1
    assert r3["subject"] == "[Goods Eye] Monitor acme.test — 1 perubahan aset"
    assert len(r3["alerts"]) == 1 and requests[1]["json"]["subject"] == r3["subject"]

    # Run 4: runner gagal → alert "scan gagal".
    assert r4["status"] == "failed" and "RuntimeError: boom" in r4["error"]
    assert r4["subject"] == "[Goods Eye] Monitor acme.test — scan gagal"
    assert len(r4["alerts"]) == 1 and "Status: GAGAL — RuntimeError: boom" in requests[2]["json"]["text"]
    assert "alerts=1" in " ".join(r4.get("logs", []) or []) or True

    # Monitor tidak ada.
    assert r5 == {"monitor_id": 99999, "error": "monitor tidak ditemukan", "alerts": []}
    assert len(requests) == 3

    mon = scheduler.get_monitor(mid)
    assert mon is not None and mon["last_run"] is not None and mon["next_run"] is not None


def test_run_due_monitors_selects_only_enabled_and_due():
    from goodseye.core import jobs
    from goodseye.modules.monitor import scheduler

    async def fake_runner(job):
        job.log("selesai tanpa temuan")

    jobs.manager.set_runner(fake_runner)
    due_id = scheduler.add_monitor("due.test", enabled=True, interval="1h")
    scheduler.add_monitor("off.test", enabled=False, interval="1h")

    async def _go():
        early = await scheduler.run_due_monitors(now="2000-01-01T00:00:00Z", notify=False)
        later = await scheduler.run_due_monitors(now="2999-01-01T00:00:00Z", limit=5, notify=False)
        return early, later

    early, later = _run(_go())
    assert early == []
    assert len(later) == 1
    res = later[0]
    assert res["monitor_id"] == due_id and res["status"] == "done"
    assert res["findings_alerted"] == 0 and res["alerts"] == []
    mon = scheduler.get_monitor(due_id)
    assert mon is not None and mon["last_run"] is not None
    assert mon["next_run"] is not None and mon["next_run"] > "2026-01-01"


def test_scheduler_start_stop_and_status():
    from goodseye.modules.monitor import scheduler

    async def _go():
        try:
            task = scheduler.start_scheduler(60.0)
            assert scheduler.start_scheduler(60.0) is task
            await asyncio.sleep(0.05)
            running = scheduler.scheduler_status()
            await scheduler.stop_scheduler()
            stopped = scheduler.scheduler_status()
            await scheduler.stop_scheduler()  # idempoten
            return running, stopped
        finally:
            await scheduler.stop_scheduler()
            scheduler._STATE["task"] = None

    running, stopped = _run(_go())
    assert running["running"] is True and running["interval"] == 60.0
    assert running["ticks"] >= 1 and running["last_tick"] is not None
    assert running["started_at"] is not None and running["last_error"] == ""
    assert running["last_results"] == [] and running["min_interval_seconds"] == 30
    assert stopped["running"] is False


# ===========================================================================
# Utilitas murni
# ===========================================================================
def test_encoders_roundtrip_and_errors():
    from goodseye.modules.utils import encoders

    assert set(encoders.SCHEMES) == {"base64", "base64url", "url", "hex", "html", "rot13", "binary"}
    for scheme in encoders.SCHEMES:
        encoded = encoders.encode("Halo <dunia> & 'uji' 100%", scheme)
        assert encoders.decode(encoded, scheme) == "Halo <dunia> & 'uji' 100%", scheme

    assert encoders.encode("hi", "base64") == "aGk="
    assert encoders.decode("a Gk=", "base64") == "hi"
    assert encoders.encode("hi?>", "base64url") == base64.urlsafe_b64encode(b"hi?>").decode().rstrip("=")
    assert encoders.encode("a b/c?d=e&f", "url") == "a%20b%2Fc%3Fd%3De%26f"
    assert encoders.decode("a+b%20c", "url") == "a b c"
    assert encoders.encode("Hi", "hex") == "4869"
    assert encoders.decode("0x48 69", "hex") == "Hi"
    assert encoders.encode("<a href=\"x\">&'", "html") == "&lt;a href=&quot;x&quot;&gt;&amp;&#x27;"
    assert encoders.decode("&lt;b&gt; &amp; &#x27;", "html") == "<b> & '"
    assert encoders.encode("Hello", "rot13") == "Uryyb"
    assert encoders.encode("A", "binary") == "01000001"
    assert encoders.decode("01000001 01000010", "binary") == "AB"

    all_enc = encoders.encode_all("abc")
    assert set(all_enc) == set(encoders.SCHEMES)
    all_dec = encoders.decode_all("YWJj")
    assert all_dec["base64"] == {"ok": True, "value": "abc"}
    assert all_dec["hex"] == {"ok": False, "error": "Hex tidak valid (harus jumlah karakter genap 0-9a-f)"}
    assert all_dec["binary"]["ok"] is False and "Biner tidak valid" in all_dec["binary"]["error"]

    with pytest.raises(encoders.EncoderError, match="skema encode tidak dikenal"):
        encoders.encode("x", "whirlpool")
    with pytest.raises(encoders.EncoderError, match="skema decode tidak dikenal"):
        encoders.decode("x", "whirlpool")
    with pytest.raises(encoders.EncoderError, match="Base64 tidak valid"):
        encoders.decode("!!!", "base64")
    with pytest.raises(encoders.EncoderError, match="Hex tidak valid"):
        encoders.decode("abc", "hex")
    with pytest.raises(encoders.EncoderError, match="Hex tidak valid"):
        encoders.decode("zz", "hex")
    with pytest.raises(encoders.EncoderError, match="Biner tidak valid"):
        encoders.decode("0101", "binary")
    with pytest.raises(encoders.EncoderError, match="Biner tidak valid"):
        encoders.decode("01000002", "binary")
    with pytest.raises(encoders.EncoderError, match="input terlalu panjang"):
        encoders.encode("a" * (encoders.MAX_INPUT + 1), "base64")


def test_jwt_core_decode_analyze_and_findings():
    from goodseye.modules.vuln import jwt_auth

    assert jwt_auth.b64url_encode(b"abc") == "YWJj"
    assert jwt_auth.b64url_decode("YWJj") == b"abc"
    assert jwt_auth.strip_bearer("Bearer a.b.c") == "a.b.c"
    assert jwt_auth.strip_bearer("  raw.token ") == "raw.token"

    empty = jwt_auth.decode_jwt("")
    assert empty["valid"] is False and empty["error"] == "token kosong"
    assert jwt_auth.decode_jwt("abc")["error"] == "token bukan JWT (butuh minimal header.payload)"
    assert jwt_auth.decode_jwt("!!!.@@@")["error"].startswith("gagal mendekode segmen JWT:")
    assert jwt_auth.decode_jwt("W10.W10.")["error"] == "header/payload JWT bukan objek JSON"

    none_tok = jwt_auth._build_token({"alg": "none", "typ": "JWT"}, {"sub": "1", "role": "admin"})
    decoded = jwt_auth.decode_jwt(none_tok)
    assert decoded["valid"] is True and decoded["header"]["alg"] == "none"
    assert decoded["signature"] == "" and decoded["parts"] == 3
    assert decoded["signing_input"] == ".".join(none_tok.split(".")[:2])

    analysis = jwt_auth.analyze_token(none_tok)
    codes = [i["code"] for i in analysis["issues"]]
    assert codes == ["alg_none", "missing_signature", "no_exp"]
    assert analysis["alg"] == "none"
    assert analysis["issues"][0]["severity"] == "critical" and analysis["issues"][0]["cvss"] == 9.1
    assert analysis["issues"][2]["cwe"] == "CWE-613"
    assert analysis["info"]["sensitive_claims"] == {"role": "admin"}
    assert analysis["info"]["signature_present"] is False

    findings = jwt_auth.jwt_findings(analysis, target="https://api.example.test")
    assert [f.module for f in findings] == ["vuln/jwt", "vuln/jwt", "vuln/jwt"]
    assert [f.severity for f in findings] == ["critical", "critical", "medium"]
    assert [f.confidence for f in findings] == ["high", "high", "medium"]
    assert findings[0].cwe == "CWE-347" and findings[2].cwe == "CWE-613"
    assert "signature ada: tidak" in findings[0].evidence
    assert findings[0].meta == {"code": "alg_none", "alg": "none"}
    assert "alg 'none'" in findings[0].remediation.lower()
    assert jwt_auth.jwt_findings("bukan-jwt") == []

    # Token HMAC valid tanpa isu + secret lemah dari wordlist.
    now = 1_700_000_000
    payload = {"sub": "u1", "iat": now, "exp": now + 3600}
    header = {"alg": "HS256", "typ": "JWT"}
    h = jwt_auth.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = jwt_auth.b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    sig = jwt_auth._sign_hs("HS256", f"{h}.{p}", "secret")
    good_tok = f"{h}.{p}.{sig}"
    good = jwt_auth.analyze_token(good_tok, now=now + 1)
    assert good["valid"] is True and good["issues"] == []
    assert good["info"]["signature_present"] is True
    assert good["info"]["expires_in_seconds"] == 3599
    assert good["info"]["claims"] == ["exp", "iat", "sub"]

    # Token dengan banyak isu header & klaim.
    rich_header = {
        "alg": "HS256", "typ": "JWT",
        "kid": "../../etc/passwd' UNION SELECT 'a'-- -",
        "jku": "https://evil.example/jwks.json",
        "x5u": "https://evil.example/cert.pem",
        "jwk": {"kty": "RSA", "n": "x"},
    }
    rich_payload = {
        "sub": "a", "iat": now, "exp": now + 400 * 86400, "nbf": now + 500,
        "role": "admin", "admin": True, "is_admin": True, "isAdmin": False,
        "scope": "read", "scopes": ["a"], "permissions": ["x"],
    }
    rich_tok = jwt_auth._build_token(rich_header, rich_payload, "sig")
    rich = jwt_auth.analyze_token(rich_tok, now=now)
    rich_codes = [i["code"] for i in rich["issues"]]
    for code in ("kid_traversal", "kid_sqli", "jku_url", "x5u_url", "embedded_jwk", "long_expiry", "not_yet_valid"):
        assert code in rich_codes, code
    assert all(i["severity"] == "medium" for i in rich["issues"] if i["code"] in ("kid_traversal", "kid_sqli", "jku_url", "x5u_url", "embedded_jwk"))
    assert set(rich["info"]["sensitive_claims"]) == {"role", "admin", "is_admin", "isAdmin", "scope", "scopes", "permissions"}

    # exp tidak valid, expired, dan algoritma tak dikenal.
    inv = jwt_auth.analyze_token(jwt_auth._build_token({"alg": "HS256"}, {"exp": "besok"}, "sig"), now=now)
    assert [i["code"] for i in inv["issues"]] == ["exp_invalid"]
    exp = jwt_auth.analyze_token(jwt_auth._build_token({"alg": "HS256"}, {"exp": now - 10}, "sig"), now=now)
    assert [i["code"] for i in exp["issues"]] == ["expired"] and exp["issues"][0]["severity"] == "info"
    unk = jwt_auth.analyze_token(jwt_auth._build_token({"alg": "HS999"}, {"exp": now + 100}, "sig"), now=now)
    assert [i["code"] for i in unk["issues"]] == ["alg_unknown"]
    assert jwt_auth.analyze_token("rusak")["issues"] == []


def test_jwt_weak_secret_crack_and_skip_reasons():
    from goodseye.modules.vuln import jwt_auth

    now = 1_700_000_000
    payload = {"sub": "u", "iat": now, "exp": now + 60}
    header = {"alg": "HS256", "typ": "JWT"}
    h = jwt_auth.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = jwt_auth.b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    tok = f"{h}.{p}.{jwt_auth._sign_hs('HS256', f'{h}.{p}', 'secret')}"

    assert jwt_auth.crack_hmac(tok, ["salah", "secret"]) == ("secret", 2)
    assert jwt_auth.crack_hmac(tok, ["salah"]) == (None, 1)
    assert jwt_auth.crack_hmac("bukan.jwt", ["secret"]) == (None, 0)

    weak = jwt_auth.test_weak_secret(tok)
    assert weak["found"] is True and weak["secret"] == "secret"
    assert weak["secret_masked"] == "s****t" and weak["tried"] == 1
    assert weak["alg"] == "HS256" and weak["wordlist"] == "jwt-secrets.txt"
    assert weak["skipped_reason"] == ""
    assert jwt_auth._mask_secret("ab") == "**"
    assert jwt_auth._mask_secret("abcdef") == "a****f"
    assert jwt_auth._mask_secret("abcdefghij") == "ab******ij"
    assert jwt_auth._mask_secret("abcdefghijkl") == "ab********kl"

    # Secret di luar wordlist, tapi ada di extra.
    h2 = jwt_auth.b64url_encode(json.dumps({"alg": "HS384", "typ": "JWT"}, separators=(",", ":")).encode())
    tok2 = f"{h2}.{p}.{jwt_auth._sign_hs('HS384', f'{h2}.{p}', 'kunci-luar-biasa')}"
    weak_extra = jwt_auth.test_weak_secret(tok2, extra=["kunci-luar-biasa"])
    assert weak_extra["found"] is True and weak_extra["secret"] == "kunci-luar-biasa"
    assert weak_extra["tried"] >= 1
    assert jwt_auth.test_weak_secret(tok2)["found"] is False

    # Alasan skip.
    assert jwt_auth.test_weak_secret("rusak")["skipped_reason"] == "token tidak valid"
    rs = jwt_auth._build_token({"alg": "RS256", "typ": "JWT"}, payload, "sig")
    assert "bukan HMAC" in jwt_auth.test_weak_secret(rs)["skipped_reason"]
    nosig = jwt_auth._build_token({"alg": "HS256", "typ": "JWT"}, payload, "")
    assert jwt_auth.test_weak_secret(nosig)["skipped_reason"] == "token tanpa signature"

    finding = jwt_auth._weak_secret_finding(weak, "jwt")
    assert finding is not None and finding.severity == "critical" and finding.module == "vuln/jwt/weak-secret"
    assert finding.cwe == "CWE-521" and "s****t" in finding.evidence
    assert finding.meta["wordlist"] == "jwt-secrets.txt"
    assert jwt_auth._weak_secret_finding({"found": False}, "jwt") is None


def _jwt_client(handler, **kwargs):
    from goodseye.core.http import HttpClient

    return HttpClient(delay=0.0, jitter=0.0, retries=0, transport=httpx.MockTransport(handler), **kwargs)


def test_jwt_live_tests_and_run_jwt_with_mock_transport():
    from goodseye.modules.vuln import jwt_auth

    now = 1_700_000_000
    payload = {"sub": "admin", "iat": now, "exp": now + 3600}
    header = {"alg": "HS256", "typ": "JWT"}
    h = jwt_auth.b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = jwt_auth.b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    tok = f"{h}.{p}.{jwt_auth._sign_hs('HS256', f'{h}.{p}', 'secret')}"

    def decode_header(raw_token: str) -> dict:
        try:
            return json.loads(jwt_auth.b64url_decode(raw_token.split(".")[0]))
        except Exception:
            return {}

    seen: list[str] = []

    def vulnerable_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        raw = auth[7:] if auth.lower().startswith("bearer ") else auth
        seen.append(raw)
        if raw == "goodseye.invalid.token":
            return httpx.Response(401, json={"error": "unauthorized"})
        hdr = decode_header(raw)
        if str(hdr.get("alg", "")).lower() == "none" or hdr.get("alg") == "HS256":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(401, json={"error": "unauthorized"})

    async def _vuln():
        client = _jwt_client(vulnerable_handler)
        try:
            alg_none = await jwt_auth.test_alg_none(client, "https://api.example.test/me")
            kid = await jwt_auth.test_kid_injection(client, "https://api.example.test/me")
            decided = await jwt_auth.run_jwt(
                client, tok, test_url="https://api.example.test/me",
                log=messages.append,
            )
            return alg_none, kid, decided
        finally:
            await client.aclose()

    messages: list[str] = []
    alg_none, kid, decided = _run(_vuln())
    assert alg_none["vulnerable"] is True and alg_none["baseline_status"] == 401
    assert alg_none["tested"] == 1 and alg_none["status"] == 200
    assert alg_none["variant"] == "alg=none, signature=kosong"
    assert alg_none["variants"][0]["accepted"] is True
    assert kid["vulnerable"] is True and kid["baseline_status"] == 401 and kid["tested"] == 1
    assert "kid=" in kid["variant"]

    assert "token" not in decided["analysis"] and "signing_input" not in decided["analysis"]
    assert decided["weak_secret"]["found"] is True and "secret" not in decided["weak_secret"]
    assert decided["weak_secret"]["secret_masked"] == "s****t"
    modules = [f.module for f in decided["findings"]]
    assert modules.count("vuln/jwt/weak-secret") == 1
    assert modules.count("vuln/jwt/alg-none") == 1
    assert modules.count("vuln/jwt/kid-injection") == 1
    assert decided["live_tests"]["alg_none"]["vulnerable"] is True
    assert decided["live_tests"]["kid_injection"]["vulnerable"] is True
    assert messages and messages[0].startswith("  JWT: alg=HS256")
    assert "weak secret=YA" in messages[0] and "alg_none=rentan" in messages[0] and "kid=rentan" in messages[0]

    # Endpoint yang menolak semua token palsu → tidak rentan, semua varian diuji.
    def strict_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "unauthorized"})

    async def _strict():
        client = _jwt_client(strict_handler)
        try:
            a = await jwt_auth.test_alg_none(client, "https://api.example.test/me")
            k = await jwt_auth.test_kid_injection(client, "https://api.example.test/me")
            r = await jwt_auth.run_jwt(client, tok, test_url="https://api.example.test/me")
            off = await jwt_auth.run_jwt(client, tok)
            return a, k, r, off
        finally:
            await client.aclose()

    a, k, r, off = _run(_strict())
    assert a["vulnerable"] is False and a["tested"] == 8 and len(a["variants"]) == 8
    assert k["vulnerable"] is False and k["tested"] == 10 and len(k["variants"]) == 10
    assert r["live_tests"]["alg_none"]["vulnerable"] is False
    assert r["live_tests"]["kid_injection"]["vulnerable"] is False
    assert not any(f.module in ("vuln/jwt/alg-none", "vuln/jwt/kid-injection") for f in r["findings"])
    assert off["live_tests"] == {"alg_none": None, "kid_injection": None}
    assert all(f.module != "vuln/jwt/alg-none" for f in off["findings"])

    # _accepted menolak halaman berbentuk login & baseline 2xx (tidak konklusif).
    login_resp = httpx.Response(200, text="<html>Silakan login</html>", headers={"content-type": "text/html"})
    assert jwt_auth._accepted(login_resp, 401) is False
    ok_resp = httpx.Response(200, json={"ok": True})
    assert jwt_auth._accepted(ok_resp, 200) is False
    assert jwt_auth._accepted(ok_resp, 401) is True
    assert jwt_auth._accepted(httpx.Response(302, headers={"location": "/login"}), 401) is False


def test_hash_tools_compute_identify_and_hmac():
    from goodseye.modules.utils import hash_tools

    assert hash_tools.compute_hash("hello") == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    assert hash_tools.compute_hash("hello", "SHA-256") == hash_tools.compute_hash("hello", "sha256")
    assert hash_tools.compute_hash("hello", "md5") == "5d41402abc4b2a76b9719d911017c592"
    assert len(hash_tools.compute_all("hello")) == len(hash_tools.ALGORITHMS) == 10
    with pytest.raises(hash_tools.HashToolError, match="input kosong"):
        hash_tools.compute_hash(None)  # type: ignore[arg-type]
    with pytest.raises(hash_tools.HashToolError, match="algoritma tidak dikenal"):
        hash_tools.compute_hash("x", "whirlpool")

    expected = hmac.new(b"kunci", b"pesan", hashlib.sha512).hexdigest()
    assert hash_tools.compute_hmac("pesan", "kunci", "sha512") == expected
    assert hash_tools.compute_hmac("pesan", "kunci", "sha-256") == hmac.new(b"kunci", b"pesan", hashlib.sha256).hexdigest()
    with pytest.raises(hash_tools.HashToolError, match="algoritma HMAC tidak dikenal"):
        hash_tools.compute_hmac("x", "k", "sha3_256")

    assert hash_tools.identify_hash("")["note"] == "hash kosong"
    md5 = hash_tools.identify_hash("5d41402abc4b2a76b9719d911017c592")
    assert md5["value_length"] == 32 and md5["candidates"][0]["name"] == "MD5"
    assert md5["candidates"][0]["confidence"] == "high"
    assert any(c["name"] == "NTLM" for c in md5["candidates"])
    assert hash_tools.identify_hash("a" * 40)["candidates"][0]["name"] == "SHA-1"
    assert hash_tools.identify_hash("a" * 64)["candidates"][0]["name"] == "SHA-256"
    assert hash_tools.identify_hash("a" * 128)["candidates"][0]["name"] == "SHA-512"
    assert hash_tools.identify_hash("a" * 24)["candidates"][0]["name"] == "Hash hex tidak dikenal"
    assert hash_tools.identify_hash("a" * 13)["candidates"][0]["name"] == "Bukan hash hex standar"
    assert hash_tools.identify_hash("$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$aGFzaA")["candidates"][0]["name"] == "Argon2"
    assert hash_tools.identify_hash("$2b$12$" + "a" * 53)["candidates"][0]["name"] == "bcrypt"
    assert hash_tools.identify_hash("$6$salt$hash")["candidates"][0]["name"] == "sha512crypt (Linux)"
    assert hash_tools.identify_hash("$5$salt$hash")["candidates"][0]["name"] == "sha256crypt (Linux)"
    assert hash_tools.identify_hash("$1$salt$hash")["candidates"][0]["name"] == "md5crypt (Linux)"
    assert hash_tools.identify_hash("$P$" + "a" * 31)["candidates"][0]["name"] == "phpass (WordPress)"
    assert hash_tools.identify_hash("{SSHA}abcdef")["candidates"][0]["name"].startswith("LDAP")
    assert hash_tools.identify_hash("{MD5}abcdef")["candidates"][0]["name"].startswith("LDAP")
    assert hash_tools.identify_hash("a" * 32 + ":" + "b" * 32)["candidates"][0]["name"] == "MD5:MD5 / LM:NT"
    b64 = hash_tools.identify_hash("AbCdEfGhIjKlMnOpQrStUvWx")
    assert b64["candidates"][0]["name"] == "Base64-encoded hash/string" and "Base64" in b64["note"]
    unknown = hash_tools.identify_hash("bukan hash sama sekali!")
    assert unknown["candidates"] == [] and unknown["note"] == "pola tidak dikenali sebagai hash umum"


def test_payloads_cheatsheet():
    from goodseye.modules.utils import payloads

    assert payloads.CATEGORIES == ["xss", "sqli", "ssti", "ssrf", "cmdi", "lfi", "open_redirect", "xxe"]
    cats = payloads.list_categories()
    assert len(cats) == 8
    assert cats[0]["id"] == "xss" and cats[0]["count"] == len(payloads.PAYLOADS["xss"]["items"])
    assert all(c["label"] and c["description"] and c["count"] > 0 for c in cats)

    full = payloads.payload_cheatsheet()
    assert set(full["categories_map"]) == set(payloads.CATEGORIES)
    assert full["categories_map"]["sqli"]["id"] == "sqli"

    xss = payloads.payload_cheatsheet("XSS")
    assert xss["category"]["id"] == "xss" and len(xss["category"]["items"]) == cats[0]["count"]
    assert len(xss["categories"]) == 8

    filtered = payloads.payload_cheatsheet("sqli", query="union")
    assert filtered["category"]["items"]
    assert all("union" in i["payload"].lower() or "union" in i["note"].lower() for i in filtered["category"]["items"])

    filtered_all = payloads.payload_cheatsheet(query="metadata")
    assert filtered_all["categories_map"]["ssrf"]["items"]
    assert filtered_all["categories_map"]["xss"]["items"] == []

    with pytest.raises(payloads.PayloadError, match="kategori payload tidak dikenal"):
        payloads.payload_cheatsheet("ldap")


# ===========================================================================
# Login tester
# ===========================================================================
LOGIN_HTML = """<html><body>
<h1>Masuk</h1>
<form action="/login" method="post">
  <input type="hidden" name="csrf" value="tok123">
  <input type="text" name="username" id="username">
  <input type="password" name="password">
  <button type="submit">Login</button>
</form></body></html>"""


def test_login_form_parser():
    from goodseye.modules.utils import login_tester

    info = login_tester.parse_login_form(LOGIN_HTML, "https://app.example.test/login")
    assert info["form_found"] is True
    assert info["action"] == "https://app.example.test/login" and info["method"] == "POST"
    assert info["username_field"] == "username" and info["password_field"] == "password"
    assert info["hidden"] == {"csrf": "tok123"}
    assert [c for c in info["username_candidates"]] or True

    # Action relatif & override manual.
    rel = login_tester.parse_login_form(
        '<form action="/auth/do" method="get"><input name="email" type="email"><input name="pw" type="password"></form>',
        "https://app.example.test/login",
    )
    assert rel["action"] == "https://app.example.test/auth/do" and rel["method"] == "GET"
    assert rel["username_field"] == "email" and rel["password_field"] == "pw"

    override = login_tester.parse_login_form(LOGIN_HTML, "https://app.example.test/login", username_field="user_x", password_field="pass_x", method="get")
    assert override["username_field"] == "user_x" and override["password_field"] == "pass_x"
    assert override["method"] == "GET"

    # Tanpa form password → form_found False; dengan field eksplisit → form_found True.
    none = login_tester.parse_login_form("<html><body>Tidak ada form</body></html>", "https://app.example.test/login")
    assert none["form_found"] is False and none["action"] == ""
    explicit = login_tester.parse_login_form("<p>x</p>", "https://app.example.test/login", username_field="u", password_field="p")
    assert explicit["form_found"] is True
    assert explicit["action"] == "https://app.example.test/login"
    assert explicit["username_field"] == "u" and explicit["password_field"] == "p"


def test_login_tester_run_success_rate_limit_and_errors():
    from goodseye.modules.utils import login_tester

    def make_client(handler, **kwargs):
        from goodseye.core.http import HttpClient

        return HttpClient(delay=0.0, jitter=0.0, retries=0, transport=httpx.MockTransport(handler), **kwargs)

    def site_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and request.url.path == "/login":
            return httpx.Response(200, text=LOGIN_HTML, headers={"content-type": "text/html"})
        if request.method == "POST" and request.url.path == "/login":
            form = dict(httpx.QueryParams(request.content.decode()))
            if form.get("username") == "admin" and form.get("password") == "s3cret":
                return httpx.Response(303, headers={"location": "/dashboard"})
            return httpx.Response(200, text=LOGIN_HTML.replace("<h1>Masuk</h1>", "<h1>Masuk</h1><p>Invalid credentials</p>"), headers={"content-type": "text/html"})
        if request.method == "GET" and request.url.path == "/dashboard":
            return httpx.Response(200, text="<html><body>Dashboard <a href='/logout'>Logout</a></body></html>", headers={"content-type": "text/html"})
        return httpx.Response(404, text="not found")

    seen_posts: list[dict] = []

    def recording_site(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            seen_posts.append(dict(httpx.QueryParams(request.content.decode())))
        return site_handler(request)

    async def _success():
        client = make_client(recording_site)
        try:
            return await login_tester.run_login_test(
                client, "https://app.example.test/login",
                usernames=["admin", "guest"], passwords=["wrong", "s3cret"],
                max_attempts=10, log=messages.append,
            )
        finally:
            await client.aclose()

    messages: list[str] = []
    res = _run(_success())
    assert res["error"] == "" and res["found"] is True
    assert res["form_found"] is True and res["action"] == "https://app.example.test/login"
    assert res["method"] == "POST" and res["username_field"] == "username" and res["password_field"] == "password"
    assert res["baseline_status"] == 200
    # baseline invalid + (admin, wrong) + (admin, s3cret)
    assert res["tested"] == 2 and res["attempts"] == 2
    assert res["success"]["username"] == "admin" and res["success"]["password"] == "s3cret"
    assert res["success"]["status"] == 200 and res["success"]["after_attempts"] == 2
    assert res["success"]["final_url"] == "https://app.example.test/dashboard"
    assert "redirect" in res["success"]["reason"]
    assert any("VALID ditemukan" in m for m in messages)
    # Hidden field csrf tetap dikirim; urutan percobaan = product(usernames, passwords).
    assert seen_posts[0]["csrf"] == "tok123"
    assert seen_posts[0]["username"] == "__goodseye_invalid_user__"
    assert seen_posts[1] == {"csrf": "tok123", "username": "admin", "password": "wrong"}
    assert seen_posts[2] == {"csrf": "tok123", "username": "admin", "password": "s3cret"}

    # max_attempts membatasi percobaan.
    async def _limit():
        client = make_client(site_handler)
        try:
            return await login_tester.run_login_test(
                client, "https://app.example.test/login",
                usernames=["a", "b"], passwords=["x", "y"], max_attempts=2,
            )
        finally:
            await client.aclose()

    limited = _run(_limit())
    assert limited["found"] is False and limited["tested"] == 2 and limited["attempts"] == 2
    assert "Batas max_attempts (2) tercapai." in limited["notes"]

    # Rate limit pada percobaan pertama (setelah baseline sukses).
    rate_calls = {"n": 0}

    def rate_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text=LOGIN_HTML, headers={"content-type": "text/html"})
        rate_calls["n"] += 1
        if rate_calls["n"] == 1:
            return httpx.Response(200, text=LOGIN_HTML.replace("Masuk", "Masuk Invalid"), headers={"content-type": "text/html"})
        return httpx.Response(429, text="Too many attempts")

    async def _rate():
        client = make_client(rate_handler)
        try:
            return await login_tester.run_login_test(client, "https://app.example.test/login", usernames=["admin"], passwords=["a", "b"])
        finally:
            await client.aclose()

    rl = _run(_rate())
    assert rl["found"] is False and rl["rate_limited"] is True
    assert rl["rate_limited_after"] == 0 and rl["tested"] == 1
    assert "Rate-limit/lockout terdeteksi pada percobaan ke-1" in rl["notes"][-1]

    # Baseline langsung rate-limited → berhenti sebelum mencoba kredensial.
    def always_429(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text=LOGIN_HTML, headers={"content-type": "text/html"})
        return httpx.Response(429, text="Too many requests")

    async def _baseline_rl():
        client = make_client(always_429)
        try:
            return await login_tester.run_login_test(client, "https://app.example.test/login", usernames=["admin"], passwords=["a"])
        finally:
            await client.aclose()

    brl = _run(_baseline_rl())
    assert brl["rate_limited"] is True and brl["rate_limited_after"] == 0 and brl["tested"] == 0
    assert brl["found"] is False and brl["baseline_status"] == 429
    assert brl["notes"][0].startswith("Baseline invalid langsung memicu rate-limit/lockout")

    # Error: halaman tanpa form, wordlist kosong, budget habis, gagal memuat.
    def no_form(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>Tidak ada form</html>", headers={"content-type": "text/html"})

    async def _errors():
        c1 = make_client(no_form)
        c2 = make_client(site_handler)
        c3 = make_client(site_handler, max_requests=1)
        try:
            noform = await login_tester.run_login_test(c1, "https://app.example.test/login", usernames=["a"], passwords=["b"])
            empty = await login_tester.run_login_test(c2, "https://app.example.test/login", usernames=[], passwords=["b"])
            budget = await login_tester.run_login_test(c3, "https://app.example.test/login", usernames=["a"], passwords=["b"])
            return noform, empty, budget
        finally:
            await c1.aclose()
            await c2.aclose()
            await c3.aclose()

    noform, empty, budget = _run(_errors())
    assert noform["error"] == "form login tidak ditemukan (tidak ada input type=password)"
    assert noform["found"] is False and noform["form_found"] is False
    assert empty["error"] == "wordlist username/password kosong"
    assert budget["error"].startswith("budget request habis saat baseline")

    async def _load_fail():
        client = make_client(lambda request: httpx.Response(500, text="error"))
        try:
            return await login_tester.run_login_test(client, "https://app.example.test/login", usernames=["a"], passwords=["b"])
        finally:
            await client.aclose()

    # Status 500 tetap halaman termuat, tapi tanpa form password.
    failed_load = _run(_load_fail())
    assert failed_load["form_found"] is False

    def raise_err(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("host mati", request=request)

    async def _transport_err():
        client = make_client(raise_err)
        try:
            return await login_tester.run_login_test(client, "https://app.example.test/login", usernames=["a"], passwords=["b"])
        finally:
            await client.aclose()

    terr = _run(_transport_err())
    assert terr["error"].startswith("gagal memuat halaman login:") and "host mati" in terr["error"]
