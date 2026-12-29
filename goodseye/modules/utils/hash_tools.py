"""Identifikasi tipe hash dari bentuknya + komputasi hash umum (offline)."""
from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
B64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

ALGORITHMS: dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_256": "SHA3-256",
    "sha3_512": "SHA3-512",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
}


class HashToolError(ValueError):
    """Algoritma tidak dikenal / input tidak valid."""


def identify_hash(value: str) -> dict[str, Any]:
    """Tebak kemungkinan algoritma dari panjang & pola hash (bukan kepastian)."""
    h = str(value or "").strip()
    candidates: list[dict[str, Any]] = []
    if not h:
        return {"value_length": 0, "candidates": [], "note": "hash kosong"}

    def add(name: str, confidence: str, note: str) -> None:
        candidates.append({"name": name, "confidence": confidence, "note": note})

    if h.startswith("$argon2"):
        add("Argon2", "high", "format PHC ($argon2id/$argon2i/$argon2d) — parameter ada di string")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if re.match(r"^\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}$", h):
        add("bcrypt", "high", "$2a$/$2b$/$2y$ bcrypt (cost 2 digit setelah prefix)")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if h.startswith("$6$"):
        add("sha512crypt (Linux)", "high", "format crypt(3) $6$ — SHA-512 crypt")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if h.startswith("$5$"):
        add("sha256crypt (Linux)", "high", "format crypt(3) $5$ — SHA-256 crypt")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if h.startswith("$1$"):
        add("md5crypt (Linux)", "high", "format crypt(3) $1$ — MD5 crypt")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if re.match(r"^\$P\$[A-Za-z0-9./]{31}$", h):
        add("phpass (WordPress)", "high", "portable hash WordPress/Drupal ($P$ + 31 karakter)")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if re.match(r"^\$[A-Za-z0-9]{1,3}\$[^$]+\$[^$]+", h):
        add("crypt(3) varian lain", "medium", "format berawalan $id$salt$hash")
    if h.startswith("{SSHA}") or h.startswith("{SHA}") or h.startswith("{MD5}"):
        add("LDAP {SSHA}/{SHA}/{MD5}", "high", "hash LDAP ber-prefix kurung kurawal")
        return {"value_length": len(h), "candidates": candidates, "note": ""}
    if re.match(r"^[A-Fa-f0-9]{32}:[A-Fa-f0-9]{32}$", h):
        add("MD5:MD5 / LM:NT", "medium", "dua hash 32-hex dipisah titik dua")
        return {"value_length": len(h), "candidates": candidates, "note": ""}

    if HEX_RE.match(h):
        n = len(h)
        by_len = {
            16: [("MySQL 4.1 (lama) / CRC-64", "low", "16 hex"),
                 ("HMAC-MD5 (half)", "low", "potongan 16 hex")],
            32: [("MD5", "high", "32 hex — MD5"), ("NTLM", "medium", "32 hex — NTLM (Windows)"),
                 ("MD4", "low", "32 hex"), ("MD5crypt tanpa prefix", "low", "32 hex")],
            40: [("SHA-1", "high", "40 hex — SHA-1"), ("RIPEMD-160", "low", "40 hex")],
            48: [("SHA-384 (terpotong)", "low", "48 hex")],
            56: [("SHA-224", "high", "56 hex — SHA-224")],
            64: [("SHA-256", "high", "64 hex — SHA-256"), ("SHA3-256", "medium", "64 hex — SHA3-256"),
                 ("BLAKE2s-256", "low", "64 hex"), ("Keccak-256", "low", "64 hex (Ethereum)")],
            96: [("SHA-384", "high", "96 hex — SHA-384"), ("SHA3-384", "medium", "96 hex")],
            128: [("SHA-512", "high", "128 hex — SHA-512"), ("SHA3-512", "medium", "128 hex — SHA3-512"),
                  ("BLAKE2b-512", "medium", "128 hex — BLAKE2b")],
        }
        for name, conf, note in by_len.get(n, []):
            add(name, conf, note)
        if n not in by_len:
            if n % 2 == 0 and 16 <= n <= 512:
                add("Hash hex tidak dikenal", "low", f"{n} karakter hex (bukan panjang standar)")
            else:
                add("Bukan hash hex standar", "low", f"{n} karakter hex")
        return {"value_length": n, "candidates": candidates, "note": ""}

    if B64_RE.match(h) and len(h) >= 20:
        n = len(h)
        note = "Base64 (kemungkinan hash biner yang di-encode Base64)"
        add("Base64-encoded hash/string", "low", f"{n} karakter Base64 — decode dulu untuk identifikasi")
        return {"value_length": n, "candidates": candidates, "note": note}

    return {"value_length": len(h), "candidates": candidates,
            "note": "pola tidak dikenali sebagai hash umum"}


def _digest(algo: str, data: bytes) -> bytes:
    key = (algo or "").strip().lower().replace("-", "").replace("_", "")
    mapping = {
        "md5": "md5", "sha1": "sha1", "sha224": "sha224", "sha256": "sha256",
        "sha384": "sha384", "sha512": "sha512", "sha3256": "sha3_256", "sha3512": "sha3_512",
        "sha3224": "sha3_224", "sha3384": "sha3_384", "blake2b": "blake2b", "blake2s": "blake2s",
        "sha3224": "sha3_224", "sha3384": "sha3_384",
    }
    std = mapping.get(key)
    if not std:
        raise HashToolError(f"algoritma tidak dikenal: {algo!r} (pilih: {', '.join(ALGORITHMS)})")
    return hashlib.new(std, data).digest()


def compute_hash(text: str, algorithm: str = "sha256") -> str:
    """Hitung digest hex dari string UTF-8."""
    if text is None:
        raise HashToolError("input kosong")
    return _digest(algorithm, str(text).encode("utf-8")).hex()


def compute_all(text: str) -> dict[str, str]:
    """Hitung semua algoritma yang didukung."""
    data = str(text if text is not None else "").encode("utf-8")
    out: dict[str, str] = {}
    for algo in ALGORITHMS:
        try:
            out[algo] = _digest(algo, data).hex()
        except HashToolError:
            continue
    return out


def compute_hmac(text: str, key: str, algorithm: str = "sha256") -> str:
    """HMAC hex dengan kunci string."""
    key_name = (algorithm or "sha256").lower().replace("-", "")
    ctor = {"sha1": hashlib.sha1, "md5": hashlib.md5, "sha256": hashlib.sha256,
            "sha384": hashlib.sha384, "sha512": hashlib.sha512}.get(key_name)
    if ctor is None:
        raise HashToolError(f"algoritma HMAC tidak dikenal: {algorithm!r} (pilih: md5, sha1, sha256, sha384, sha512)")
    return hmac.new(str(key).encode("utf-8"), str(text).encode("utf-8"), ctor).hexdigest()
