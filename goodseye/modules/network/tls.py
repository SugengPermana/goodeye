"""TLS inspection: SAN, issuer, expiry, protokol, cipher, fingerprint, kelemahan umum."""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import ipaddress
import socket
import ssl
from typing import Any

from ...core.findings import Finding

_WEAK_SIG_OIDS = {"1.2.840.113549.1.1.5", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.2", "1.2.840.10040.4.3"}


def _name_attrs(name) -> dict[str, str]:
    out: dict[str, str] = {}
    if not name:
        return out
    for attr in name:
        out[attr.oid._name] = attr.value
    return out


def parse_der_certificate(der: bytes) -> dict[str, Any]:
    """Parse sertifikat DER (X.509) → dict metadata + flags kelemahan."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, ed448, rsa

    cert = x509.load_der_x509_certificate(der)
    now = dt.datetime.now(dt.timezone.utc)
    not_before = cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
    not_after = cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
    san: list[str] = []
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        san = [str(v) for v in ext.get_values_for_type(x509.DNSName)] + [str(v) for v in ext.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    subject = _name_attrs(cert.subject)
    issuer = _name_attrs(cert.issuer)
    sig_oid = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
    pub = cert.public_key()
    key_type, key_bits = type(pub).__name__, 0
    if isinstance(pub, rsa.RSAPublicKey):
        key_type, key_bits = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_type, key_bits = "EC", pub.key_size
    else:
        key_type = type(pub).__name__
    issues: list[str] = []
    if not_after <= now:
        issues.append("expired")
    elif (not_after - now).days <= 14:
        issues.append("expiring-soon")
    if subject == issuer:
        issues.append("self-signed")
    if sig_oid in ("md5", "sha1") or (cert.signature_algorithm_oid and cert.signature_algorithm_oid.dotted_string in _WEAK_SIG_OIDS):
        issues.append("weak-signature")
    if key_type == "RSA" and 0 < key_bits < 2048:
        issues.append("weak-key")
    return {
        "subject": subject,
        "issuer": issuer,
        "san": san,
        "not_before": not_before.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_left": int((not_after - now).total_seconds() // 86400),
        "signature_algorithm": sig_oid,
        "key_type": key_type,
        "key_bits": key_bits,
        "serial": format(cert.serial_number, "x"),
        "sha256": hashlib.sha256(der).hexdigest(),
        "issues": issues,
    }


def _default_port(host: str, port: int | None) -> int:
    return int(port or 443)


async def _handshake(host: str, port: int, *, server_hostname: str | None, timeout: float, min_version=None, max_version=None,
                     ciphers: str | None = None, context: ssl.SSLContext | None = None) -> dict[str, Any]:
    if context is None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            if min_version is not None:
                context.minimum_version = min_version
            if max_version is not None:
                context.maximum_version = max_version
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
        if ciphers:
            try:
                context.set_ciphers(ciphers)
            except ssl.SSLError as exc:
                return {"ok": False, "error": str(exc)}
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port, ssl=context, server_hostname=server_hostname), timeout=timeout)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    sslobj = writer.get_extra_info("ssl_object")
    der = None
    protocol = cipher = None
    if sslobj is not None:
        try:
            der = sslobj.getpeercert(binary_form=True)
        except Exception:
            der = None
        protocol = sslobj.version()
        c = sslobj.cipher()
        cipher = c[0] if c else None
    try:
        writer.close()
        await writer.wait_closed()
    except Exception:
        pass
    return {"ok": True, "der": der, "protocol": protocol, "cipher": cipher}


async def inspect_tls(host: str, port: int = 443, *, timeout: float = 6.0, server_hostname: str | None = None,
                      check_legacy: bool = True) -> dict[str, Any]:
    """Inspeksi TLS satu endpoint. Return dict; 'error' diisi bila handshake gagal."""
    port = int(port)
    sni = server_hostname
    if not sni:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            sni = host
    result: dict[str, Any] = {"host": host, "port": port, "server_hostname": sni, "ok": False}
    main = await _handshake(host, port, server_hostname=sni, timeout=timeout)
    if not main.get("ok"):
        result["error"] = main.get("error")
        return result
    der = main.get("der")
    if not der:
        result["error"] = "server tidak mengirim sertifikat"
        return result
    try:
        cert = parse_der_certificate(der)
    except Exception as exc:
        result["error"] = f"gagal parse sertifikat: {exc}"
        return result
    result.update({"ok": True, **cert, "protocol": main.get("protocol"), "cipher": main.get("cipher")})
    # hostname match
    target_name = sni or host
    names = cert["san"] or [cert["subject"].get("commonName", "")]
    matched = False
    try:
        ipaddress.ip_address(target_name)
        matched = any(ipaddress.ip_address(target_name) == ipaddress.ip_address(n) for n in cert["san"] if _is_ip(n))
    except ValueError:
        for n in names:
            n = n.lower().lstrip("*.")
            if n and (target_name == n or target_name.endswith("." + n) or target_name == n.removeprefix("*.")):
                matched = True
                break
    result["hostname_match"] = matched
    flags = list(cert["issues"])
    if not matched:
        flags.append("hostname-mismatch")
    if check_legacy:
        legacy: list[str] = []
        for label, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            try:
                ctx.minimum_version = ver
                ctx.maximum_version = ver
                try:
                    ctx.set_ciphers("ALL:@SECLEVEL=0")
                except ssl.SSLError:
                    pass
            except Exception:
                continue
            r = await _handshake(host, port, server_hostname=sni, timeout=min(timeout, 4.0), context=ctx)
            if r.get("ok"):
                legacy.append(label)
        result["legacy_protocols"] = legacy
        flags.extend([f"supports-{p.lower()}" for p in legacy])
    result["flags"] = flags
    return result


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


async def inspect_tls_url(url: str, *, timeout: float = 6.0) -> dict[str, Any]:
    from urllib.parse import urlparse

    parsed = urlparse(url if "://" in url else "https://" + url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    return await inspect_tls(host, port, timeout=timeout, server_hostname=parsed.hostname if not _is_ip(parsed.hostname or "") else None)


def tls_findings(info: dict[str, Any], target: str) -> list[Finding]:
    if not info.get("ok"):
        return []
    flags = info.get("flags") or []
    subject = info.get("subject") or {}
    issuer = info.get("issuer") or {}
    ev = (
        f"Endpoint: {info.get('host')}:{info.get('port')} ({info.get('protocol')}, {info.get('cipher')})\n"
        f"Subject: {subject}\nIssuer: {issuer}\n"
        f"Valid: {info.get('not_before')} → {info.get('not_after')} ({info.get('days_left')} hari lagi)\n"
        f"SAN: {', '.join(info.get('san') or []) or '-'}\n"
        f"SHA256: {info.get('sha256')}\nFlags: {', '.join(flags) or '-'}"
    )
    findings: list[Finding] = []
    if "expired" in flags:
        findings.append(Finding(target=target, module="network/tls", name="Sertifikat TLS kedaluwarsa", severity="high", confidence="high", evidence=ev, remediation="Perpanjang/renovasi sertifikat dan aktifkan auto-renew (ACME).", cwe="CWE-298", cvss=7.4))
    elif "expiring-soon" in flags:
        findings.append(Finding(target=target, module="network/tls", name="Sertifikat TLS akan segera kedaluwarsa", severity="low", confidence="high", evidence=ev, remediation="Renovasi sertifikat sebelum kedaluwarsa dan otomatiskan perpanjangan.", cwe="CWE-298"))
    if "hostname-mismatch" in flags:
        findings.append(Finding(target=target, module="network/tls", name="Sertifikat TLS tidak cocok dengan hostname", severity="medium", confidence="high", evidence=ev, remediation="Terbitkan sertifikat dengan SAN yang mencakup hostname target.", cwe="CWE-295", cvss=5.3))
    if "self-signed" in flags:
        findings.append(Finding(target=target, module="network/tls", name="Sertifikat TLS self-signed", severity="low", confidence="high", evidence=ev, remediation="Gunakan sertifikat dari CA tepercaya.", cwe="CWE-295"))
    if "weak-signature" in flags or "weak-key" in flags:
        findings.append(Finding(target=target, module="network/tls", name="Sertifikat TLS memakai algoritma/kunci lemah", severity="medium", confidence="high", evidence=ev, remediation="Gunakan RSA ≥2048 atau ECDSA P-256 dengan signature SHA-256+.", cwe="CWE-327", cvss=5.9))
    legacy = info.get("legacy_protocols") or []
    if legacy:
        findings.append(Finding(target=target, module="network/tls", name=f"Protokol TLS lama didukung: {', '.join(legacy)}", severity="medium", confidence="high", evidence=ev, remediation="Nonaktifkan TLS 1.0/1.1; wajibkan TLS 1.2+ (idealnya TLS 1.3).", cwe="CWE-326", cvss=5.9))
    weak_cipher = info.get("cipher") and any(w in str(info.get("cipher")).upper() for w in ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5"))
    if weak_cipher:
        findings.append(Finding(target=target, module="network/tls", name="Cipher suite TLS lemah", severity="medium", confidence="high", evidence=ev, remediation="Gunakan cipher AEAD modern (AES-GCM/ChaCha20) dan nonaktifkan cipher lemah.", cwe="CWE-327"))
    return findings
