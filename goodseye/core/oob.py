"""Out-of-Band manager: Interactsh (public/self-hosted) + custom webhook callback.

Data sensitif (correlation id, secret, private key, raw interaction) disimpan
terenkripsi di SQLite dan tidak ditulis ke log/report.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import string
import time
from datetime import timedelta
from typing import Any
from urllib.parse import urlparse

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms

try:  # cryptography >= 43 memindahkan mode CFB ke modul decrepit
    from cryptography.hazmat.decrepit.ciphers.modes import CFB as _CFB
except ImportError:  # pragma: no cover - cryptography lama
    from cryptography.hazmat.primitives.ciphers.modes import CFB as _CFB

from .. import crypto, db
from . import settings as app_settings
from .logger import get_logger
from .redaction import redact_text

log = get_logger("oob")

_LOWER_ALNUM = string.ascii_lowercase + string.digits
_LETTERS = string.ascii_lowercase
SUPPORTED_PROVIDERS = ("interactsh_public", "interactsh_self", "webhook")
INTERACTSH_PROVIDERS = ("interactsh_public", "interactsh_self")


class OOBError(RuntimeError):
    pass


def _rand_id(n: int, first_letter: bool = False) -> str:
    chars = [secrets.choice(_LETTERS)] if first_letter else []
    chars += [secrets.choice(_LOWER_ALNUM) for _ in range(n - len(chars))]
    return "".join(chars)


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


class OOBManager:
    def __init__(self, provider: str | None = None, *, transport: httpx.AsyncBaseTransport | None = None,
                 timeout: float = 12.0, scan_id: int | None = None):
        self.provider_override = provider
        self.transport = transport
        self.timeout = timeout
        self.scan_id = scan_id
        self._seen: set[str] = set()

    # ------------------------------------------------------------------
    # Konfigurasi & helper
    # ------------------------------------------------------------------
    def _cfg(self) -> dict[str, Any]:
        return app_settings.get_oob_config()

    def _resolve_provider(self, provider: str | None = None) -> str:
        p = (provider or self.provider_override or self._cfg().get("provider") or "interactsh_public").strip()
        if p not in SUPPORTED_PROVIDERS:
            raise OOBError(f"provider OOB tidak dikenal: {p} (pilih: {', '.join(SUPPORTED_PROVIDERS)})")
        return p

    def _interactsh_base(self, provider: str) -> tuple[str, str]:
        cfg = self._cfg()
        if provider == "interactsh_public":
            server = str(cfg.get("server") or "oast.pro").strip()
            base = server if "://" in server else f"https://{server}"
        else:
            server = str(cfg.get("self_hosted_url") or "").strip()
            if not server:
                raise OOBError("self_hosted_url belum diisi untuk provider interactsh_self")
            base = server if "://" in server else f"https://{server}"
        base = base.rstrip("/")
        host = _host_of(base)
        if not host:
            raise OOBError("server Interactsh tidak valid")
        return base, host

    def _callback_base(self) -> str:
        cb = str(self._cfg().get("callback_base_url") or "").strip().rstrip("/")
        if not cb:
            raise OOBError("callback_base_url belum diisi untuk provider webhook")
        if "://" not in cb:
            cb = "https://" + cb
        return cb

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            timeout=self.timeout,
            transport=self.transport,
            headers={"User-Agent": "Goods-Eye-OOB/2.0"},
        )

    def _new_rsa_key(self) -> tuple[str, str]:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")
        pub_der = key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem, base64.b64encode(pub_der).decode("ascii")

    # ------------------------------------------------------------------
    # Session
    # ------------------------------------------------------------------
    async def create_session(self, scan_id: int | None = None, provider: str | None = None,
                             ttl_hours: float | None = None) -> dict:
        provider = self._resolve_provider(provider)
        cfg = self._cfg()
        ttl = float(ttl_hours if ttl_hours is not None else (cfg.get("session_ttl_hours") or 24))
        corr = _rand_id(20)
        secret = _rand_id(32)
        private_pem = ""
        public_b64 = ""
        registered = 0
        if provider in INTERACTSH_PROVIDERS:
            base, domain = self._interactsh_base(provider)
            private_pem, public_b64 = self._new_rsa_key()
            payload = {"public-key": public_b64, "secret-key": secret, "correlation-id": corr}
            try:
                async with self._client() as client:
                    resp = await client.post(f"{base}/register", json=payload)
            except httpx.HTTPError as exc:
                raise OOBError(f"gagal mendaftar ke server Interactsh ({base}): {exc}") from exc
            if resp.status_code >= 400:
                raise OOBError(f"server Interactsh menolak registrasi (HTTP {resp.status_code})")
            registered = 1
        else:
            base = self._callback_base()
            domain = _host_of(base)
            if not domain:
                raise OOBError("callback_base_url tidak valid")
        now = db.utcnow()
        expires = now + timedelta(hours=ttl)
        sid = db.execute(
            "INSERT INTO oob_sessions(scan_id, provider, correlation_id_enc, domain, secret_enc, private_key_enc, "
            "registered, created_at, expires_at, closed) VALUES(?,?,?,?,?,?,?,?,?,0)",
            (
                scan_id if scan_id is not None else self.scan_id,
                provider,
                crypto.encrypt_str(corr),
                domain,
                crypto.encrypt_str(secret),
                crypto.encrypt_str(private_pem) if private_pem else None,
                registered,
                now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            ),
        )
        session = self.load_session(sid)
        assert session is not None
        session["server_base"] = base
        session["public_key_b64"] = public_b64
        return session

    def load_session(self, session_id: int) -> dict | None:
        row = db.query_one("SELECT * FROM oob_sessions WHERE id = ?", (session_id,))
        if not row:
            return None
        return self._row_to_model(row)

    def _row_to_model(self, row: dict) -> dict:
        def dec(v):
            if not v:
                return ""
            try:
                return crypto.decrypt_str(v)
            except crypto.CryptoError:
                return ""

        model = {
            "id": row["id"],
            "scan_id": row.get("scan_id"),
            "provider": row.get("provider"),
            "correlation_id": dec(row.get("correlation_id_enc")),
            "domain": row.get("domain") or "",
            "secret": dec(row.get("secret_enc")),
            "private_key": dec(row.get("private_key_enc")),
            "registered": bool(row.get("registered")),
            "closed": bool(row.get("closed")),
            "created_at": row.get("created_at"),
            "expires_at": row.get("expires_at"),
        }
        if model["provider"] in INTERACTSH_PROVIDERS:
            try:
                base, _ = self._interactsh_base(model["provider"])
            except OOBError:
                base = ""
        else:
            try:
                base = self._callback_base()
            except OOBError:
                base = ""
        model["server_base"] = base
        return model

    def public_session(self, session: dict) -> dict:
        return {
            "id": session["id"],
            "scan_id": session.get("scan_id"),
            "provider": session["provider"],
            "domain": session["domain"],
            "registered": session.get("registered", False),
            "closed": session.get("closed", False),
            "created_at": session.get("created_at"),
            "expires_at": session.get("expires_at"),
            "url_pattern": self._url_pattern(session),
        }

    def _url_pattern(self, session: dict) -> str:
        if session["provider"] == "webhook":
            base = session.get("server_base") or self._safe_callback_base()
            return f"{base}/oob/c/<token>.{session['correlation_id']}"
        return f"http://<token>.{session['correlation_id']}.{session['domain']}"

    def _safe_callback_base(self) -> str:
        try:
            return self._callback_base()
        except OOBError:
            return ""

    # ------------------------------------------------------------------
    # Probe URL
    # ------------------------------------------------------------------
    def new_probe(self, session: dict, vector: str = "") -> dict:
        token = _rand_id(8, first_letter=True)
        corr = session["correlation_id"]
        if session["provider"] == "webhook":
            base = session.get("server_base") or self._callback_base()
            url = f"{base}/oob/c/{token}.{corr}"
            host = f"{token}.{corr}.{session['domain']}"
        else:
            host = f"{token}.{corr}.{session['domain']}"
            url = f"http://{host}"
        return {"token": token, "host": host, "url": url, "vector": vector, "session_id": session["id"]}

    # ------------------------------------------------------------------
    # Polling & dekripsi
    # ------------------------------------------------------------------
    def _interaction_token(self, interaction: dict) -> str:
        unique = interaction.get("unique-id") or interaction.get("unique_id")
        if unique:
            return str(unique).split(".")[0]
        full = interaction.get("full-id") or interaction.get("full_id") or ""
        if full:
            return str(full).split(".")[0]
        return ""

    def _decrypt_aes_key(self, private_pem: str, enc_b64: str) -> bytes:
        key = serialization.load_pem_private_key(private_pem.encode("ascii"), password=None)
        raw = base64.b64decode(enc_b64)
        errors: list[Exception] = []
        # OAEP lebih dulu: OAEP punya verifikasi integritas, sedangkan PKCS1v15
        # tidak. Mendekripsi ciphertext OAEP dengan PKCS1v15 bisa "berhasil"
        # dengan byte acak (padding kebetulan valid) sehingga OAEP tidak pernah
        # dicoba. PKCS1v15 dipakai sebagai fallback terakhir.
        schemes = (
            ("oaep-sha256", {"padding": padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)}),
            ("oaep-sha1", {"padding": padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(), label=None)}),
            ("pkcs1v15", {"padding": padding.PKCS1v15()}),
        )
        for name, kwargs in schemes:
            try:
                plain = key.decrypt(raw, **kwargs)
            except Exception as exc:  # coba skema padding berikutnya
                errors.append(exc)
                continue
            if name == "pkcs1v15" and len(plain) not in (16, 24, 32):
                errors.append(ValueError(f"panjang kunci AES tidak valid: {len(plain)} byte"))
                continue
            return plain
        raise OOBError(f"gagal mendekripsi AES key dari server Interactsh: {errors[-1]}")

    def _decrypt_interaction(self, aes_key: bytes, data_b64: str) -> dict:
        raw = base64.b64decode(data_b64)
        if len(raw) < 32:
            raise OOBError("data interaksi terlalu pendek")
        iv, ct = raw[:16], raw[16:]
        cipher = Cipher(algorithms.AES(aes_key), _CFB(iv))
        decryptor = cipher.decryptor()
        plain = decryptor.update(ct) + decryptor.finalize()
        # buang padding PKCS7 bila ada
        if plain and plain[-1] <= 16 and plain.endswith(bytes([plain[-1]]) * plain[-1]):
            try:
                text = plain[: -plain[-1]].decode("utf-8")
                return json.loads(text)
            except Exception:
                pass
        return json.loads(plain.decode("utf-8", errors="replace"))

    async def _poll_interactsh(self, session: dict) -> list[dict]:
        base = session.get("server_base")
        if not base:
            base, _ = self._interactsh_base(session["provider"])
        params = {"id": session["correlation_id"], "secret": session["secret"]}
        try:
            async with self._client() as client:
                resp = await client.get(f"{base}/poll", params=params)
        except httpx.HTTPError as exc:
            raise OOBError(f"polling Interactsh gagal: {exc}") from exc
        if resp.status_code >= 400:
            raise OOBError(f"polling Interactsh ditolak (HTTP {resp.status_code})")
        try:
            payload = resp.json()
        except ValueError:
            return []
        data = payload.get("data") or []
        if not data or not payload.get("aes_key"):
            return []
        aes_key = self._decrypt_aes_key(session["private_key"], payload["aes_key"])
        interactions: list[dict] = []
        for entry in data:
            try:
                item = self._decrypt_interaction(aes_key, entry)
                if isinstance(item, dict):
                    interactions.append(item)
            except Exception as exc:
                log.warning("gagal mendekripsi interaksi OOB: %s", exc)
        return interactions

    @staticmethod
    def _canonical_raw(raw: Any) -> str:
        """Representasi stabil untuk deteksi duplikat (bukan ciphertext acak)."""
        try:
            return json.dumps(raw, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return repr(raw)

    def _store_interaction(self, session_id: int, probe_token: str, protocol: str, source_ip: str, raw: dict) -> bool:
        """Simpan interaksi (raw terenkripsi). Return False bila duplikat."""
        canonical = self._canonical_raw(raw)
        identity = hashlib.sha256(
            f"{session_id}:{probe_token}:{protocol}:{source_ip}:{canonical}".encode("utf-8")
        ).hexdigest()
        if identity in self._seen:
            return False
        # Fernet memakai nonce acak sehingga ciphertext selalu berbeda; duplikat
        # dideteksi dari isi plaintext, bukan dari membandingkan blob.
        for row in db.query(
            "SELECT raw_json FROM oob_interactions WHERE oob_session_id = ? AND probe_token = ?",
            (session_id, probe_token),
        ):
            try:
                existing = crypto.decrypt_json(row["raw_json"])
            except crypto.CryptoError:
                continue
            if self._canonical_raw(existing) == canonical:
                self._seen.add(identity)
                return False
        self._seen.add(identity)
        blob = crypto.encrypt_json(raw)
        db.execute(
            "INSERT INTO oob_interactions(oob_session_id, probe_token, protocol, source_ip, raw_json, created_at) VALUES(?,?,?,?,?,?)",
            (session_id, probe_token, protocol, source_ip, blob, db.now_iso()),
        )
        return True

    async def poll(self, session: dict) -> list[dict]:
        """Ambil interaksi baru; simpan ke DB & return model interaksi ternormalisasi."""
        if session.get("closed"):
            return []
        sid = session["id"]
        if session["provider"] not in INTERACTSH_PROVIDERS:
            # Provider webhook: interaksi sudah tersimpan saat callback masuk
            # (/oob/c/{token}.{corr}); poll hanya membaca ulang tanpa menyimpan lagi.
            stored: list[dict] = []
            for r in db.query("SELECT * FROM oob_interactions WHERE oob_session_id = ? ORDER BY id", (sid,)):
                try:
                    item = crypto.decrypt_json(r["raw_json"])
                except crypto.CryptoError:
                    continue
                if not isinstance(item, dict):
                    continue
                stored.append({
                    "probe_token": r.get("probe_token") or self._interaction_token(item),
                    "protocol": r.get("protocol") or "unknown",
                    "source_ip": r.get("source_ip") or "",
                    "raw": item,
                    "created_at": r.get("created_at"),
                })
            return stored
        raw_items = await self._poll_interactsh(session)
        new_items: list[dict] = []
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            token = self._interaction_token(item)
            protocol = str(item.get("protocol") or item.get("type") or "unknown").lower()
            source_ip = str(item.get("remote-address") or item.get("remote_address") or item.get("source-ip") or "")
            fresh = self._store_interaction(sid, token, protocol, source_ip, item)
            if fresh:
                new_items.append({
                    "probe_token": token,
                    "protocol": protocol,
                    "source_ip": source_ip,
                    "raw": item,
                    "created_at": db.now_iso(),
                })
        return new_items

    async def wait_for_tokens(self, session: dict, tokens: set[str] | list[str], timeout: float = 8.0,
                              interval: float = 1.5) -> list[dict]:
        wanted = {str(t) for t in (tokens or [])}
        if not wanted:
            return []
        deadline = time.monotonic() + max(0.0, timeout)
        collected: list[dict] = []
        while True:
            try:
                items = await self.poll(session)
            except OOBError as exc:
                log.warning("OOB poll error: %s", exc)
                items = []
            for item in items:
                if item["probe_token"] in wanted:
                    collected.append(item)
            if collected or time.monotonic() >= deadline:
                return collected
            await asyncio.sleep(min(interval, max(0.05, deadline - time.monotonic())))

    # ------------------------------------------------------------------
    # Webhook callback
    # ------------------------------------------------------------------
    def record_webhook_interaction(self, token_corr: str, protocol: str, source_ip: str, raw: dict) -> bool:
        """Dipanggil route callback /oob/c/{token}.{corr} untuk provider webhook."""
        token_corr = (token_corr or "").strip().strip(".")
        rows = db.query("SELECT * FROM oob_sessions WHERE provider = 'webhook' AND closed = 0 ORDER BY id DESC LIMIT 50")
        for row in rows:
            session = self._row_to_model(row)
            corr = session["correlation_id"]
            if token_corr.endswith("." + corr):
                token = token_corr[: -(len(corr) + 1)]
            elif token_corr == corr:
                token = ""
            else:
                continue
            payload = dict(raw or {})
            payload.setdefault("protocol", protocol)
            payload.setdefault("unique-id", token)
            payload.setdefault("remote-address", source_ip)
            self._store_interaction(session["id"], token, protocol.lower(), source_ip, payload)
            return True
        return False

    # ------------------------------------------------------------------
    # Tutup, status, tampilan
    # ------------------------------------------------------------------
    async def close_session(self, session_id: int) -> bool:
        session = self.load_session(session_id)
        if not session:
            return False
        if session["provider"] in INTERACTSH_PROVIDERS and session.get("registered") and not session.get("closed"):
            base = session.get("server_base") or ""
            if base:
                try:
                    async with self._client() as client:
                        await client.post(
                            f"{base}/deregister",
                            json={"correlation-id": session["correlation_id"], "secret-key": session["secret"]},
                        )
                except httpx.HTTPError:
                    pass
        db.execute("UPDATE oob_sessions SET closed = 1 WHERE id = ?", (session_id,))
        return True

    async def test_callback(self) -> dict:
        """Registrasi + poll sekali untuk memastikan provider berfungsi."""
        provider = self._resolve_provider()
        session = await self.create_session(provider=provider)
        try:
            if provider in INTERACTSH_PROVIDERS:
                await self.poll(session)
            return {"ok": True, "provider": provider, "domain": session["domain"], "url_pattern": self._url_pattern(session)}
        finally:
            await self.close_session(session["id"])

    def list_sessions(self, include_closed: bool = False, limit: int = 50) -> list[dict]:
        sql = "SELECT * FROM oob_sessions"
        if not include_closed:
            sql += " WHERE closed = 0"
        sql += " ORDER BY id DESC LIMIT ?"
        rows = db.query(sql, (int(limit),))
        out = []
        for row in rows:
            sess = self._row_to_model(row)
            pub = self.public_session(sess)
            cnt = db.query_one(
                "SELECT COUNT(*) AS n FROM oob_interactions WHERE oob_session_id = ?", (row["id"],)
            )
            pub["interaction_count"] = int(cnt["n"]) if cnt else 0
            out.append(pub)
        return out

    def list_interactions(self, session_id: int | None = None, limit: int = 100) -> list[dict]:
        if session_id is not None:
            rows = db.query(
                "SELECT * FROM oob_interactions WHERE oob_session_id = ? ORDER BY id DESC LIMIT ?",
                (session_id, int(limit)),
            )
        else:
            rows = db.query("SELECT * FROM oob_interactions ORDER BY id DESC LIMIT ?", (int(limit),))
        out = []
        for row in rows:
            try:
                raw = crypto.decrypt_json(row["raw_json"])
            except crypto.CryptoError:
                raw = {}
            raw_text = json.dumps(raw, ensure_ascii=False, indent=2) if isinstance(raw, (dict, list)) else str(raw)
            out.append({
                "id": row["id"],
                "oob_session_id": row["oob_session_id"],
                "probe_token": row["probe_token"],
                "protocol": row["protocol"],
                "source_ip": row["source_ip"],
                "created_at": row["created_at"],
                "raw": redact_text(raw_text, 4000),
            })
        return out

    def status(self) -> dict:
        active = db.query_one("SELECT COUNT(*) AS n FROM oob_sessions WHERE closed = 0")
        total = db.query_one("SELECT COUNT(*) AS n FROM oob_interactions")
        cfg = self._cfg()
        return {
            "provider": cfg.get("provider"),
            "server": cfg.get("server"),
            "self_hosted_url": cfg.get("self_hosted_url") or "",
            "callback_base_url": cfg.get("callback_base_url") or "",
            "active_sessions": int(active["n"]) if active else 0,
            "interactions": int(total["n"]) if total else 0,
            "sessions": self.list_sessions(include_closed=False, limit=20),
        }


def derive_callback_tokens(probe: dict) -> tuple[str, str]:
    """(token, correlation_id) dari dict probe."""
    return probe.get("token", ""), probe.get("correlation_id", "")
