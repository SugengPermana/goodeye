"""Encoder/decoder utilitas: Base64, Base64URL, URL, Hex, HTML entity, ROT13, JWT inspector."""
from __future__ import annotations

import base64
import binascii
import codecs
import html
import json
from typing import Any
from urllib.parse import quote, unquote, unquote_plus

SCHEMES: dict[str, str] = {
    "base64": "Base64",
    "base64url": "Base64URL (tanpa padding)",
    "url": "URL encode (percent)",
    "hex": "Hex (UTF-8)",
    "html": "HTML entity",
    "rot13": "ROT13",
    "binary": "Biner (8-bit)",
}

MAX_INPUT = 200_000


class EncoderError(ValueError):
    """Input tidak valid untuk skema encode/decode tertentu."""


def _check(data: str) -> str:
    text = "" if data is None else str(data)
    if len(text) > MAX_INPUT:
        raise EncoderError(f"input terlalu panjang (maks {MAX_INPUT} karakter)")
    return text


def _b64_decode(text: str, *, urlsafe: bool = False) -> bytes:
    cleaned = "".join(text.split())
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        if urlsafe:
            return base64.urlsafe_b64decode(cleaned.encode("ascii"))
        return base64.b64decode(cleaned.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise EncoderError(f"Base64 tidak valid: {exc}") from exc


def encode(data: str, scheme: str) -> str:
    """Encode teks dengan skema tertentu."""
    text = _check(data)
    key = (scheme or "").strip().lower()
    if key == "base64":
        return base64.b64encode(text.encode("utf-8")).decode("ascii")
    if key == "base64url":
        return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")
    if key == "url":
        return quote(text, safe="")
    if key == "hex":
        return text.encode("utf-8").hex()
    if key == "html":
        return html.escape(text, quote=True)
    if key == "rot13":
        return codecs.encode(text, "rot_13")
    if key == "binary":
        return " ".join(format(b, "08b") for b in text.encode("utf-8"))
    raise EncoderError(f"skema encode tidak dikenal: {scheme!r} (pilih: {', '.join(SCHEMES)})")


def decode(data: str, scheme: str) -> str:
    """Decode teks dari skema tertentu. Return string UTF-8 (fallback latin-1)."""
    text = _check(data)
    key = (scheme or "").strip().lower()
    raw: bytes
    if key == "base64":
        raw = _b64_decode(text)
    elif key == "base64url":
        raw = _b64_decode(text, urlsafe=True)
    elif key == "url":
        return unquote_plus(text)
    elif key == "hex":
        cleaned = "".join(text.split()).removeprefix("0x").removeprefix("0X")
        if len(cleaned) % 2 or any(c not in "0123456789abcdefABCDEF" for c in cleaned):
            raise EncoderError("Hex tidak valid (harus jumlah karakter genap 0-9a-f)")
        raw = bytes.fromhex(cleaned)
    elif key == "html":
        return html.unescape(text)
    elif key == "rot13":
        return codecs.decode(text, "rot_13")
    elif key == "binary":
        bits = "".join(text.split())
        if not bits or len(bits) % 8 or any(c not in "01" for c in bits):
            raise EncoderError("Biner tidak valid (harus kelipatan 8 bit 0/1)")
        raw = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    else:
        raise EncoderError(f"skema decode tidak dikenal: {scheme!r} (pilih: {', '.join(SCHEMES)})")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def encode_all(data: str) -> dict[str, str]:
    """Encode ke semua skema sekaligus (abaikan yang gagal)."""
    out: dict[str, str] = {}
    for scheme in SCHEMES:
        try:
            out[scheme] = encode(data, scheme)
        except EncoderError:
            continue
    return out


def decode_all(data: str) -> dict[str, Any]:
    """Coba decode dengan semua skema; hasil berisi nilai atau pesan error per skema."""
    out: dict[str, Any] = {}
    for scheme in SCHEMES:
        try:
            out[scheme] = {"ok": True, "value": decode(data, scheme)}
        except EncoderError as exc:
            out[scheme] = {"ok": False, "error": str(exc)}
    return out


def jwt_inspect(token: str) -> dict[str, Any]:
    """Inspeksi JWT tanpa verifikasi signature (delegasi ke vuln.jwt_auth)."""
    from ..vuln import jwt_auth

    analysis = jwt_auth.analyze_token(token)
    analysis.pop("token", None)
    analysis.pop("signing_input", None)
    # pastikan signed input/secret tidak bocor di hasil
    return analysis


def jwt_decode(token: str) -> dict[str, Any]:
    """Dekode header/payload JWT saja (tanpa analisis)."""
    from ..vuln import jwt_auth

    decoded = jwt_auth.decode_jwt(token)
    decoded.pop("token", None)
    decoded.pop("signing_input", None)
    return decoded


def pretty_json(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, indent=2)
    except (TypeError, ValueError):
        return str(value)
