"""CLI Goods Eye — antarmuka utama berbasis terminal.

Perintah bisa dijalankan langsung (``goodseye scan ...``) atau lewat CLI
interaktif bernomor (``goodseye`` / ``goodseye shell``). Tanpa argumen di
terminal TTY, Goods Eye langsung membuka shell interaktif.
Branding: Goods Eye · Developed by Geng.
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Sequence

from . import APP_NAME, CREDIT, __version__, auth, config, db
from .core.findings import Finding, list_findings, severity_rank
from .theme import print_banner

# ---------------------------------------------------------------------------
# Utilitas output
# ---------------------------------------------------------------------------
def _setup_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass


def _out(text: str = "") -> None:
    try:
        print(text)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode("ascii"))


def _err(text: str) -> None:
    try:
        print(text, file=sys.stderr)
    except UnicodeEncodeError:
        print(text.encode("ascii", "replace").decode("ascii"), file=sys.stderr)


def _print_banner() -> None:
    print_banner()
    _out("")


def _print_json(obj: Any) -> None:
    _out(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def _bool_text(value: bool) -> str:
    return "ya" if value else "tidak"


def _parse_opt_value(raw: str) -> Any:
    text = raw.strip()
    low = text.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "none"):
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        return text


def _add_scan_option_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--scope", action="append", default=[], help="Token scope tambahan (domain/wildcard/IP/CIDR/URL); boleh berulang atau dipisah koma")
    p.add_argument("--engagement", default="", help="Nama engagement (memakai scope allowlist engagement)")
    p.add_argument("--auth-profile", default="", help="Nama auth profile terenkripsi")
    p.add_argument("--ports", default=None, help="Spesifikasi port (mis. top100, 80,443, 1-1024)")
    p.add_argument("--delay", type=float, default=None, help="Jeda antar request (detik)")
    p.add_argument("--jitter", type=float, default=None, help="Jitter rate limiter (0-1)")
    p.add_argument("--timeout", type=float, default=None, help="Timeout request (detik)")
    p.add_argument("--retries", type=int, default=None, help="Jumlah retry")
    p.add_argument("--concurrency", type=int, default=None, help="Concurrency request")
    p.add_argument("--max-requests", type=int, default=None, help="Batas total request untuk scan ini")
    p.add_argument("--allow-intrusive", action="store_true", help="Izinkan template intrusive (default: tidak)")
    p.add_argument("--allow-write", action="store_true", help="Izinkan uji tulis non-destruktif (API/bucket)")
    p.add_argument("--no-blind", action="store_true", help="Matikan blind OOB untuk profil yang mengaktifkannya")
    p.add_argument("--opt", action="append", default=[], metavar="KEY=VALUE", help="Opsi engine tambahan (boleh berulang)")
    p.add_argument("--json", action="store_true", help="Keluarkan hasil sebagai JSON (log disembunyikan)")


def _build_scan_options(args: argparse.Namespace) -> dict[str, Any]:
    options: dict[str, Any] = {}
    scopes: list[str] = []
    for raw in args.scope or []:
        scopes.extend(t.strip() for t in str(raw).split(",") if t.strip())
    if scopes:
        options["scope"] = scopes
    if getattr(args, "auth_profile", ""):
        options["auth_profile"] = args.auth_profile
    if getattr(args, "ports", None):
        options["ports"] = args.ports
    for key, attr in (
        ("delay", "delay"), ("jitter", "jitter"), ("timeout", "timeout"),
        ("retries", "retries"), ("concurrency", "concurrency"), ("max_requests", "max_requests"),
    ):
        value = getattr(args, attr, None)
        if value is not None:
            options[key] = value
    if getattr(args, "allow_intrusive", False):
        options["allow_intrusive"] = True
    if getattr(args, "allow_write", False):
        options["allow_write"] = True
    if getattr(args, "no_blind", False):
        options["blind"] = False
    for raw in getattr(args, "opt", []) or []:
        if "=" not in raw:
            raise SystemExit(f"opsi --opt tidak valid: {raw!r} (format KEY=VALUE)")
        key, _, val = raw.partition("=")
        key = key.strip()
        if not key:
            raise SystemExit(f"opsi --opt tidak valid: {raw!r}")
        options[key] = _parse_opt_value(val)
    return options


# ---------------------------------------------------------------------------
# Scan job (streaming)
# ---------------------------------------------------------------------------
def _job_findings(scan_id: int, limit: int = 1000) -> list[dict[str, Any]]:
    return list_findings(scan_id, limit=limit)


def _job_assets(scan_id: int, limit: int = 1000) -> list[dict[str, Any]]:
    rows = db.query("SELECT kind, value, meta_json, created_at FROM assets WHERE scan_id = ? ORDER BY id LIMIT ?", (scan_id, int(limit)))
    for row in rows:
        row["meta"] = db.loads(row.pop("meta_json", None), {}) or {}
    return rows


def _print_findings(findings: Iterable[Any], *, evidence_lines: int = 4) -> None:
    items = list(findings)
    if not items:
        _out("  (tidak ada temuan)")
        return
    for f in items:
        if isinstance(f, Finding):
            sev, name, module, target, evidence = f.severity, f.name, f.module, f.target, f.evidence
        else:
            sev = f.get("severity") or "info"
            name = f.get("name") or ""
            module = f.get("module") or ""
            target = f.get("target") or ""
            evidence = f.get("evidence") or ""
        _out(f"  [{str(sev).upper():<8}] {name}  ·  {module}  ·  {target}")
        lines = [ln for ln in str(evidence).splitlines() if ln.strip()]
        for line in lines[:evidence_lines]:
            _out(f"      {line[:220]}")
        if len(lines) > evidence_lines:
            _out(f"      … (+{len(lines) - evidence_lines} baris evidence)")


async def _run_scan_job(
    *,
    target: str,
    profile: str,
    engagement: str | None = None,
    options: dict[str, Any] | None = None,
    stream: bool = True,
) -> Any:
    from .core import engine  # noqa: F401  (memastikan runner terpasang)
    from .core.jobs import manager

    job = await manager.submit(
        kind="scan", target=target, profile=profile, engagement=engagement or None,
        options=options or {},
    )
    q = manager.subscribe(job.id)
    printed = 0
    try:
        while True:
            logs = job.logs
            while printed < len(logs):
                if stream:
                    _out(logs[printed])
                printed += 1
            done = job.task is None or job.task.done()
            if done:
                break
            try:
                await asyncio.wait_for(q.get(), timeout=0.2)
            except asyncio.TimeoutError:
                pass
            # drain antrian agar tidak penuh
            while not q.empty():
                try:
                    q.get_nowait()
                except Exception:  # noqa: BLE001
                    break
        logs = job.logs
        while printed < len(logs):
            if stream:
                _out(logs[printed])
            printed += 1
    finally:
        manager.unsubscribe(q, job.id)
    # pastikan task selesai tanpa exception yang tidak tertangani
    if job.task is not None:
        try:
            await job.task
        except Exception:  # noqa: BLE001
            pass
    return job


def _nik_items_from_args(args: argparse.Namespace) -> list[dict[str, str]]:
    from .modules.osint.nik import parse_input_item, parse_nik_file

    items: list[dict[str, str]] = []
    file_path = getattr(args, "file", None)
    if file_path:
        for nik, name in parse_nik_file(file_path):
            items.append({"nik": nik, "name": name})
    raw_niks = list(getattr(args, "nik", None) or [])
    label = (getattr(args, "name", None) or "").strip()
    if raw_niks:
        for raw in raw_niks:
            nik, inline_name = parse_input_item(raw)
            use_name = inline_name or (label if len(raw_niks) == 1 else "")
            items.append({"nik": nik, "name": use_name})
    for entry in getattr(args, "entries", None) or []:
        nik, name = parse_input_item(entry)
        items.append({"nik": nik, "name": name})
    return [it for it in items if it.get("nik") or it.get("name")]


# ---------------------------------------------------------------------------
# init / reset-password / shell
# ---------------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    _print_banner()
    db.init_db()
    if auth.count_users() > 0:
        user = auth.first_user() or {}
        _out(f"Goods Eye sudah terinisialisasi (user: {user.get('username')}). Data: {config.data_dir()}")
        _out("Buka CLI interaktif dengan `goodseye` (atau `bash goodseye.sh`).")
        _out("Gunakan `goodseye reset-password` bila lupa password.")
        return 0
    username = (args.username or "geng").strip()
    password = args.password or os.environ.get("GOODSEYE_PASSWORD") or ""
    if not password:
        if not sys.stdin.isatty():
            _err("Password tidak diberikan. Gunakan --password atau env GOODSEYE_PASSWORD.")
            return 2
        password = getpass.getpass(f"Password untuk user '{username}' (min. 12 karakter): ")
        confirm = getpass.getpass("Ulangi password: ")
        if password != confirm:
            _err("Password tidak cocok.")
            return 2
    try:
        user_id = auth.create_user(username, password)
    except ValueError as exc:
        _err(f"Gagal membuat user: {exc}")
        return 2
    _out(f"✓ User '{username}' dibuat (id {user_id}). Data runtime: {config.data_dir()}")
    totp_enabled = False
    if not args.no_2fa and not args.password and sys.stdin.isatty():
        try:
            answer = input("Aktifkan 2FA TOTP sekarang? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer in ("y", "ya", "yes"):
            setup = auth.totp_setup(user_id)
            _out("")
            _out("Secret TOTP (masukkan manual ke aplikasi authenticator):")
            _out(f"  Secret : {setup['secret']}")
            _out(f"  URI    : {setup['otpauth_uri']}")
            code = input("Masukkan kode 6 digit dari authenticator: ").strip()
            try:
                codes = auth.totp_confirm(user_id, code)
                totp_enabled = True
                _out("✓ 2FA aktif. Simpan recovery codes berikut (hanya ditampilkan sekali):")
                for c in codes:
                    _out(f"  {c}")
            except ValueError as exc:
                _err(f"2FA tidak diaktifkan: {exc}")
    _out("")
    _out("Langkah berikutnya:")
    _out("  1. Jalankan CLI interaktif: goodseye          (atau: bash goodseye.sh)")
    _out("  2. Tambahkan scope: goodseye scope add --engagement <nama> --target <domain> --type <tipe>")
    _out("  3. Scan: goodseye scan https://example.com --profile web-full --scope example.com")
    _out("  Menu interaktif berisi scan & recon, source review, NIK offline, scope, laporan, OOB, monitor, dll.")
    if not totp_enabled:
        _out("  (2FA TOTP ditawarkan saat inisialisasi pertama; CLI lokal tetap bisa dipakai tanpa login.)")
    return 0


def cmd_reset_password(args: argparse.Namespace) -> int:
    db.init_db()
    row = auth.get_user_row_by_username(args.username) if args.username else auth.first_user()
    if not row:
        _err("User tidak ditemukan. Jalankan `goodseye init` terlebih dahulu.")
        return 2
    _out(f"Reset password lokal untuk user '{row['username']}' (id {row['id']}) — hanya dari mesin backend.")
    password = args.password or os.environ.get("GOODSEYE_PASSWORD") or ""
    if not password:
        if not sys.stdin.isatty():
            _err("Password baru tidak diberikan. Gunakan --password atau env GOODSEYE_PASSWORD.")
            return 2
        password = getpass.getpass("Password baru (min. 12 karakter): ")
        confirm = getpass.getpass("Ulangi password baru: ")
        if password != confirm:
            _err("Password tidak cocok.")
            return 2
    problem = auth.password_problem(password, row["username"])
    if problem:
        _err(f"Password lemah: {problem}")
        return 2
    db.execute("UPDATE users SET password_hash = ? WHERE id = ?", (auth.hash_password(password), row["id"]))
    revoked = auth.revoke_all_sessions(row["id"])
    if args.disable_2fa:
        db.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret = NULL, recovery_codes_enc = NULL WHERE id = ?",
            (row["id"],),
        )
    _out(f"✓ Password user '{row['username']}' direset. {revoked} session di-revoke.")
    if args.disable_2fa:
        _out("✓ 2FA dinonaktifkan.")
    return 0


def cmd_shell(args: argparse.Namespace) -> int:
    """Buka CLI interaktif (menu bernomor + perintah langsung)."""
    from .shell import run_shell

    db.init_db()
    return run_shell()


# ---------------------------------------------------------------------------
# Scope
# ---------------------------------------------------------------------------
def _detect_scope_type(target: str) -> str:
    from .core.scope import extract_host, is_ip

    t = target.strip()
    if "://" in t:
        return "url"
    if "/" in t:
        return "cidr"
    if "*" in t:
        return "wildcard"
    if is_ip(extract_host(t)):
        return "ip"
    return "domain"


def cmd_scope(args: argparse.Namespace) -> int:
    from .core import scope as scope_mod

    db.init_db()
    if args.scope_cmd == "add":
        target = (args.target or args.target_opt or "").strip()
        if not args.engagement or not target:
            _err("--engagement dan --target wajib diisi.")
            return 2
        kind = args.type or _detect_scope_type(target)
        try:
            rule = scope_mod.add_scope(args.engagement, target, kind)
        except ValueError as exc:
            _err(f"Scope tidak valid: {exc}")
            return 2
        _out(f"✓ Scope ditambahkan: [{args.engagement}] {rule.target} ({rule.type})")
        return 0
    if args.scope_cmd == "list":
        rows = scope_mod.list_scopes(args.engagement or None)
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Belum ada scope.")
            return 0
        _out(f"{'ID':<5} {'ENGAGEMENT':<20} {'TIPE':<10} TARGET")
        for r in rows:
            _out(f"{r['id']:<5} {r['engagement']:<20} {r['type']:<10} {r['target']}")
        return 0
    if args.scope_cmd == "remove":
        ok = scope_mod.remove_scope(args.id)
        if not ok:
            _err(f"Scope id {args.id} tidak ditemukan.")
            return 1
        _out(f"✓ Scope id {args.id} dihapus.")
        return 0
    return 2


# ---------------------------------------------------------------------------
# recon / scan
# ---------------------------------------------------------------------------
def _check_scope_supplied(args: argparse.Namespace) -> bool:
    if getattr(args, "engagement", ""):
        return True
    from .core.scope import ScopeGuard

    raw = _build_scan_options(args).get("scope")
    if raw:
        try:
            return len(ScopeGuard(rules=[(t, _detect_scope_type(t)) for t in raw])) > 0
        except Exception:  # noqa: BLE001
            return True
    return False


def cmd_recon(args: argparse.Namespace) -> int:
    if not _check_scope_supplied(args):
        _err("Scope wajib: tambahkan --scope <domain/URL> atau --engagement <nama> (allowlist harus didefinisikan).")
        _err("Contoh: goodseye recon example.com --scope example.com")
        return 2
    options = _build_scan_options(args)
    job = asyncio.run(_run_scan_job(
        target=args.target, profile="recon-fast", engagement=args.engagement or None,
        options=options, stream=not args.json,
    ))
    return _finish_scan_output(job, as_json=args.json, include_nik=False)


def cmd_scan(args: argparse.Namespace) -> int:
    from .core.profiles import get_profile, profile_names

    db.init_db()
    profile = (args.profile or "bugbounty-default").strip().lower()
    prof = get_profile(profile)
    if prof is None:
        _err(f"Scan profile tidak dikenal: {args.profile!r}. Pilihan: {', '.join(profile_names())}")
        return 2
    options = _build_scan_options(args)
    nik_mode = bool(prof.get("offline")) or profile == "nik-scan"
    if nik_mode:
        items = _nik_items_from_args(args)
        if not items and args.target:
            from .modules.osint.nik import parse_input_item

            nik, name = parse_input_item(args.target)
            items = [{"nik": nik, "name": name}]
        if not items:
            _err("Tidak ada NIK. Berikan target NIK atau gunakan --nik / --file (mis. `goodseye nik scan --file data.csv`).")
            return 2
        options.pop("scope", None)
        options["nik_items"] = items
        target = args.target if args.target else "NIK batch"
    else:
        if not args.target:
            _err(f"Target wajib diisi untuk profil {profile}.")
            return 2
        target = args.target
        if args.engagement:
            has = bool(options.get("scope"))
            if not has:
                from .core.scope import list_scopes

                if not list_scopes(args.engagement):
                    _err(f"Engagement '{args.engagement}' belum memiliki aturan scope. Tambahkan lewat `goodseye scope add` atau --scope.")
                    return 2
        elif not options.get("scope"):
            _err("Scope wajib: tambahkan --scope <domain/URL/CIDR> atau --engagement <nama>.")
            _err("Engine menolak target di luar allowlist (deny by default).")
            return 2
    job = asyncio.run(_run_scan_job(
        target=target, profile=profile, engagement=args.engagement or None,
        options=options, stream=not args.json,
    ))
    return _finish_scan_output(job, as_json=args.json, include_nik=nik_mode)


def _finish_scan_output(job: Any, *, as_json: bool, include_nik: bool = False) -> int:
    # ambil row terbaru (options mungkin sudah diperbarui engine, mis. _nik_result)
    row = db.query_one("SELECT * FROM scans WHERE id = ?", (job.id,)) or {}
    options = db.loads(row.get("options_json"), {}) or {}
    findings = _job_findings(job.id)
    assets = _job_assets(job.id) if as_json else _job_assets(job.id, limit=60)
    if as_json:
        payload: dict[str, Any] = {
            "id": job.id,
            "profile": job.profile,
            "target": row.get("target") or job.target,
            "engagement": row.get("engagement") or job.engagement or "",
            "status": job.status,
            "error": job.error or row.get("error") or "",
            "created_at": row.get("created_at") or job.created_at,
            "started_at": row.get("started_at") or job.started_at,
            "finished_at": row.get("finished_at") or job.finished_at,
            "findings_count": len(findings),
            "assets_count": len(assets),
            "findings": findings,
            "assets": assets,
            "options": options,
        }
        if include_nik and options.get("_nik_result"):
            payload["nik_result"] = options["_nik_result"]
        _print_json(payload)
    else:
        if include_nik and options.get("_nik_result"):
            from .modules.osint.nik import DISCLAIMER, format_nik_text

            batch = options["_nik_result"]
            _out("")
            _out("── Hasil Analisis NIK (offline) ──")
            for r in batch.get("results") or []:
                _out(format_nik_text(r))
                _out("")
            _out(
                f"Ringkasan: {batch.get('valid', 0)}/{batch.get('total', 0)} valid · "
                f"{batch.get('invalid', 0)} tidak valid · {batch.get('duplicates', 0)} duplikat"
            )
            _out(f"Catatan: {DISCLAIMER}")
        else:
            _out("")
            _out(f"── Hasil scan #{job.id} ({job.status}) ──")
            if job.error:
                _out(f"Error: {job.error}")
            _out(f"Temuan: {len(findings)} · Aset: {len(assets)}")
            _out("")
            _out("Temuan:")
            _print_findings(findings)
            if assets:
                _out("")
                _out("Aset (sebagian):")
                for a in assets[:40]:
                    _out(f"  [{a.get('kind') or '-':<14}] {str(a.get('value') or '')[:160]}")
                if len(assets) > 40:
                    _out(f"  … dan {len(assets) - 40} aset lainnya")
            _out("")
            _out(f"Laporan: goodseye report {job.id} --format html")
    if job.status in ("failed",):
        return 1
    if job.status == "cancelled":
        return 130
    return 0


# ---------------------------------------------------------------------------
# NIK (top-level)
# ---------------------------------------------------------------------------
def cmd_nik(args: argparse.Namespace) -> int:
    from .modules.osint import nik as nik_mod

    db.init_db()
    if args.nik_cmd == "scan":
        items = _nik_items_from_args(args)
        if not items:
            _err("Tidak ada NIK yang diberikan. Contoh: goodseye nik scan --nik 3201011505900001 --name 'Budi'")
            _err("atau: goodseye nik scan --file data.csv          (kolom: NIK,Nama)")
            return 2
        batch = nik_mod.scan_nik_batch(items)
        out_path = args.out
        if args.json:
            content = nik_mod.export_json(batch)
        elif args.csv:
            content = nik_mod.export_csv(batch.get("results") or [])
        else:
            content = None
        if out_path:
            Path(out_path).parent.mkdir(parents=True, exist_ok=True)
            Path(out_path).write_text(content if content is not None else _nik_text_report(batch), encoding="utf-8")
            _out(f"✓ Hasil NIK disimpan ke {out_path}")
            _out(f"Ringkasan: {batch['valid']}/{batch['total']} valid · {batch['invalid']} tidak valid · {batch['duplicates']} duplikat")
            _out(f"Catatan: {nik_mod.DISCLAIMER}")
            return 0
        if content is not None:
            _out(content.rstrip("\n"))
            _err(f"\nCatatan: {nik_mod.DISCLAIMER}")
            return 0
        _out(_nik_text_report(batch))
        return 0
    if args.nik_cmd == "regions":
        wilayah = nik_mod.load_wilayah()
        stats = nik_mod.wilayah_stats()
        if args.query:
            rows = nik_mod.search_regions(args.query, limit=args.limit)
            if args.json:
                _print_json({"query": args.query, "count": len(rows), "results": rows})
                return 0
            if not rows:
                _out(f"Tidak ada wilayah yang cocok dengan '{args.query}'.")
                return 0
            for r in rows:
                extra = f" — {r.get('province') or r.get('regency') or ''}".rstrip(" —")
                _out(f"  {r['code']:<8} {r['level']:<15} {r['name']}{extra}")
            return 0
        if args.json:
            provinces = [{"code": c, "name": n} for c, n in sorted(wilayah["provinces"].items())]
            _print_json({"stats": stats, "provinces": provinces})
            return 0
        _out(f"Dataset wilayah Kemendagri: {stats['provinces']} provinsi · {stats['regencies']} kabupaten/kota · {stats['districts']} kecamatan")
        _out("")
        _out("Provinsi:")
        for code, name in sorted(wilayah["provinces"].items()):
            _out(f"  {code}  {name}")
        _out("")
        _out("Cari wilayah: goodseye nik regions --query \"bandung\"")
        return 0
    return 2


def _nik_text_report(batch: dict[str, Any]) -> str:
    from .modules.osint.nik import DISCLAIMER, format_nik_text

    lines: list[str] = []
    lines.append("── Hasil Analisis NIK (offline) ──")
    for r in batch.get("results") or []:
        lines.append(format_nik_text(r))
        lines.append("")
    gender = batch.get("gender") or {}
    lines.append(
        f"Ringkasan: {batch.get('valid', 0)}/{batch.get('total', 0)} valid · "
        f"{batch.get('invalid', 0)} tidak valid · {batch.get('duplicates', 0)} duplikat"
    )
    lines.append(f"Jenis kelamin: Laki-laki {gender.get('Laki-laki', 0)} · Perempuan {gender.get('Perempuan', 0)}")
    by_prov = batch.get("by_province") or {}
    if by_prov:
        lines.append("Sebaran provinsi: " + ", ".join(f"{k} ({v})" for k, v in list(by_prov.items())[:15]))
    lines.append("")
    lines.append(f"Catatan: {DISCLAIMER}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Report & diff
# ---------------------------------------------------------------------------
def cmd_report(args: argparse.Namespace) -> int:
    from .modules.report import generate_report

    db.init_db()
    scan = db.query_one("SELECT id FROM scans WHERE id = ?", (args.scan_id,))
    if not scan:
        _err(f"Scan #{args.scan_id} tidak ditemukan.")
        return 2
    try:
        info = generate_report(
            args.scan_id, fmt=args.format, include_assets=not args.no_assets,
            include_diff=not args.no_diff, save=True, out_dir=args.out_dir,
        )
    except ValueError as exc:
        _err(f"Gagal membuat laporan: {exc}")
        return 2
    if args.stdout:
        _out(info["content"])
        return 0
    _out(f"✓ Laporan {info['format'].upper()} untuk scan #{info['scan_id']} dibuat.")
    _out(f"  Judul    : {info['title']}")
    _out(f"  Temuan   : {info['findings']} · Aset: {info['assets']}")
    _out(f"  File     : {info.get('path')}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    from .core import diff as diff_mod
    from .modules.report import generate_diff_report

    db.init_db()
    from_scan, to_scan = args.from_scan, args.to_scan
    if from_scan is None or to_scan is None:
        pair = diff_mod.latest_two_scans(args.engagement or None)
        if not pair:
            _err("Tidak ditemukan dua snapshot scan. Berikan --from dan --to secara eksplisit.")
            return 2
        from_scan, to_scan = pair
        if not args.json:
            _out(f"Memakai dua scan terakhir: #{from_scan} → #{to_scan}")
    if not db.query_one("SELECT id FROM scans WHERE id = ?", (from_scan,)) or not db.query_one("SELECT id FROM scans WHERE id = ?", (to_scan,)):
        _err("Scan asal/tujuan tidak ditemukan.")
        return 2
    result = diff_mod.diff_scans(int(from_scan), int(to_scan), engagement=args.engagement or None, save=True)
    report_info = None
    if args.format:
        report_info = generate_diff_report(
            args.engagement or result.get("engagement") or "", int(from_scan), int(to_scan),
            fmt=args.format, diff_result=result, save=True, out_dir=args.out_dir,
        )
    if args.json:
        payload = dict(result)
        if report_info:
            payload["report"] = {k: v for k, v in report_info.items() if k != "content"}
        _print_json(payload)
        return 0
    _out(f"Diff #{from_scan} → #{to_scan}" + (f" · engagement {args.engagement}" if args.engagement else ""))
    _out(f"Aset lama: {result.get('total_old', 0)} · Aset baru: {result.get('total_new', 0)} · Perubahan: {len(result.get('changes') or [])}")
    if not result.get("changes"):
        _out("  (tidak ada perubahan)")
    for ch in result.get("changes") or []:
        _out(f"  [{str(ch.get('severity') or 'info').upper():<8}] {ch.get('message') or diff_mod.describe_change(ch)}")
    if report_info:
        _out("")
        _out(f"✓ Laporan diff {report_info['format'].upper()}: {report_info.get('path')}")
    return 0


# ---------------------------------------------------------------------------
# Auth profile
# ---------------------------------------------------------------------------
def cmd_auth_profile(args: argparse.Namespace) -> int:
    from .core import authprofiles

    db.init_db()
    if args.ap_cmd == "list":
        rows = authprofiles.list_profiles_public()
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Belum ada auth profile.")
            return 0
        _out(f"{'ID':<4} {'NAMA':<22} {'TIPE':<16} {'DIPERBARUI':<22} HEADER/COOKIE (masked)")
        for r in rows:
            masked = ", ".join(f"{k}: {v}" for k, v in (r.get("headers") or {}).items())
            if r.get("cookies"):
                masked += (" | " if masked else "") + "cookies: " + ", ".join((r.get("cookies") or {}).keys())
            _out(f"{r['id']:<4} {r['name']:<22} {r['type']:<16} {str(r.get('updated_at') or ''):<22} {masked}")
        return 0
    if args.ap_cmd == "remove":
        if authprofiles.delete_profile(args.name):
            _out(f"✓ Auth profile '{args.name}' dihapus.")
            return 0
        _err(f"Auth profile '{args.name}' tidak ditemukan.")
        return 1
    if args.ap_cmd == "add":
        name = args.name
        ptype = ""
        cfg: dict[str, Any] = {}
        if args.bearer is not None:
            ptype = "bearer"
            cfg = {"token": args.bearer, "header": args.header_name or "Authorization"}
            if args.prefix is not None:
                cfg["prefix"] = args.prefix
        elif args.api_key is not None:
            ptype = "api_key"
            cfg = {"value": args.api_key, "header": args.header_name or "X-API-Key"}
            if args.query_param:
                cfg["query_param"] = args.query_param
        elif args.basic is not None:
            ptype = "basic"
            if ":" not in args.basic:
                _err("Format --basic harus USER:PASSWORD")
                return 2
            u, _, pw = args.basic.partition(":")
            cfg = {"username": u, "password": pw}
        elif args.form_login:
            ptype = "form"
            password = args.password
            if password is None:
                password = getpass.getpass(f"Password form login untuk '{args.username or ''}': ") if sys.stdin.isatty() else os.environ.get("GOODSEYE_FORM_PASSWORD", "")
            if not args.username or password == "":
                _err("Form login membutuhkan --username dan --password (atau env GOODSEYE_FORM_PASSWORD).")
                return 2
            extra: dict[str, str] = {}
            for raw in args.extra_field or []:
                if "=" in raw:
                    k, _, v = raw.partition("=")
                    extra[k.strip()] = v
            cfg = {
                "login_url": args.form_login, "username": args.username, "password": password,
                "username_field": args.user_field or "username", "password_field": args.pass_field or "password",
                "extra_fields": extra, "fail_text": args.fail_text or "",
                "token_field": args.token_field or "", "token_header": args.token_header or "Authorization",
                "content_type": args.content_type or "form",
            }
        elif args.oauth2_token_url:
            ptype = "oauth2_client"
            secret = args.client_secret
            if secret is None:
                secret = os.environ.get("GOODSEYE_CLIENT_SECRET", "")
            if not args.client_id or not secret:
                _err("oauth2 membutuhkan --client-id dan --client-secret (atau env GOODSEYE_CLIENT_SECRET).")
                return 2
            cfg = {
                "token_url": args.oauth2_token_url, "client_id": args.client_id, "client_secret": secret,
                "scope": args.oauth_scope or "", "client_auth": args.client_auth or "body",
            }
        elif args.cookie is not None:
            ptype = "cookie"
            cfg = {"raw": args.cookie}
        elif args.header:
            ptype = "header"
            headers: dict[str, str] = {}
            for raw in args.header:
                if ":" not in raw:
                    _err(f"Format --header harus 'Nama: nilai' (diberikan: {raw!r})")
                    return 2
                k, _, v = raw.partition(":")
                headers[k.strip()] = v.strip()
            cfg = {"headers": headers}
        else:
            _err("Tentukan tipe auth profile: --bearer, --api-key, --basic, --form-login, --oauth2-token-url, --cookie, atau --header.")
            return 2
        try:
            pid = authprofiles.save_profile(name, ptype, cfg)
        except authprofiles.AuthProfileError as exc:
            _err(f"Gagal menyimpan auth profile: {exc}")
            return 2
        from .core.logger import audit

        audit(None, "auth_profile.save", f"name={name} type={ptype}")
        _out(f"✓ Auth profile '{name}' ({ptype}) disimpan terenkripsi (id {pid}).")
        _out("Secret tidak ditampilkan; gunakan `goodseye auth-profile list` untuk melihat versi masked.")
        return 0
    return 2


# ---------------------------------------------------------------------------
# OOB
# ---------------------------------------------------------------------------
def cmd_oob(args: argparse.Namespace) -> int:
    from .core.oob import OOBManager

    db.init_db()
    mgr = OOBManager()
    if args.oob_cmd == "status":
        st = mgr.status()
        if args.json:
            _print_json(st)
            return 0
        _out("OOB status")
        _out(f"  Provider       : {st.get('provider')}")
        _out(f"  Server         : {st.get('server')}")
        if st.get("self_hosted_url"):
            _out(f"  Self-hosted    : {st['self_hosted_url']}")
        if st.get("callback_base_url"):
            _out(f"  Callback base  : {st['callback_base_url']}")
        _out(f"  Session aktif  : {st.get('active_sessions')}")
        _out(f"  Interaksi      : {st.get('interactions')}")
        return 0
    if args.oob_cmd == "sessions":
        rows = mgr.list_sessions(include_closed=not args.active, limit=args.limit)
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Belum ada OOB session.")
            return 0
        for s in rows:
            _out(
                f"  #{s.get('id')} [{s.get('provider')}] domain={s.get('domain') or '-'} "
                f"status={s.get('status')} interaksi={s.get('interactions_count', s.get('interactions', 0))} "
                f"expiry={s.get('expires_at') or '-'}"
            )
        return 0
    if args.oob_cmd == "interactions":
        rows = mgr.list_interactions(session_id=args.session, limit=args.limit)
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Belum ada interaksi.")
            return 0
        for it in rows:
            _out(
                f"  #{it.get('id')} session={it.get('oob_session_id')} {it.get('protocol')} "
                f"dari {it.get('source_ip') or '-'} pada {it.get('created_at')} (detail terenkripsi)"
            )
        return 0
    if args.oob_cmd == "test":
        async def _go() -> dict[str, Any]:
            return await mgr.test_callback()

        try:
            res = asyncio.run(_go())
        except Exception as exc:  # noqa: BLE001
            _err(f"Test callback gagal: {exc}")
            return 1
        if args.json:
            _print_json(res)
        else:
            _out(f"✓ Callback berfungsi via {res.get('provider')} — domain: {res.get('domain')}")
            _out(f"  URL pattern: {res.get('url_pattern')}")
        return 0
    if args.oob_cmd == "close":

        async def _close() -> bool:
            return await mgr.close_session(args.id)

        ok = asyncio.run(_close())
        if ok:
            _out(f"✓ OOB session #{args.id} ditutup.")
            return 0
        _err(f"OOB session #{args.id} tidak ditemukan.")
        return 1
    return 2


# ---------------------------------------------------------------------------
# OSINT
# ---------------------------------------------------------------------------
def _emit_osint(args: argparse.Namespace, payload: dict[str, Any], findings: list[Finding], *, title: str) -> int:
    if getattr(args, "json", False):
        out = dict(payload)
        out["findings"] = [f.to_dict() for f in findings]
        _print_json(out)
        return 0
    _out(f"── {title} ──")
    _out(json.dumps({k: v for k, v in payload.items() if k not in ("matches",)}, ensure_ascii=False, indent=2, default=str)[:6000])
    _out("")
    _out("Temuan:")
    _print_findings(findings)
    return 0


def cmd_osint(args: argparse.Namespace) -> int:
    from . import settings as settings_mod
    from .core.http import plain_client
    from .modules.osint import cloud_buckets, email_breach, github_secrets, intel

    db.init_db()
    if args.osint_cmd == "nik":
        return cmd_nik(args)

    async def _run() -> int:
        client = plain_client(delay=0.2, timeout=15.0, retries=1)
        log_fn = (lambda m: _err(m)) if getattr(args, "json", False) else (lambda m: _out(m))
        try:
            if args.osint_cmd == "email":
                if not args.domain and not args.url:
                    _err("Sertakan --domain atau --url.")
                    return 2
                names = [n.strip() for n in (args.names or "").split(",") if n.strip()]
                report = await email_breach.run_email_osint(
                    client, domain=args.domain, base_url=args.url, names=names, breach=args.breach,
                    smtp_probe_enabled=args.smtp_probe, gravatar=args.gravatar,
                    github_org=args.github_org, github_repo=args.github_repo,
                    token=settings_mod.integration("github_token"), log=log_fn,
                )
                findings = email_breach.email_findings(report, args.domain or args.url or "email-osint")
                return _emit_osint(args, report, findings, title="OSINT Email & Breach")
            if args.osint_cmd == "github":
                token = args.token or settings_mod.integration("github_token") or ""
                if not (args.org or args.repo or args.query or args.code_query):
                    _err("Sertakan --org, --repo, --query, atau --code-query.")
                    return 2
                report = await github_secrets.run_github_osint(
                    client, org=args.org, repo=args.repo, query=args.query, token=token,
                    scan_js=not args.no_scan_js, code_query=args.code_query,
                    max_repos=args.max_repos, verify=args.verify, log=log_fn,
                )
                matches = report.get("matches") or []
                target = args.repo or args.org or args.query or args.code_query or "github"
                findings = github_secrets.matches_to_findings(matches, target)
                public_report = dict(report)
                public_report["matches"] = github_secrets.public_matches(matches)
                return _emit_osint(args, public_report, findings, title="OSINT GitHub / Secret Scanning")
            if args.osint_cmd == "buckets":
                names = [n.strip() for n in (args.name or []) if n.strip()]
                if not names:
                    _err("Sertakan minimal satu --name.")
                    return 2
                providers = [p.strip().lower() for p in (args.providers or "").split(",") if p.strip()] or None
                report = await cloud_buckets.enumerate_buckets(
                    names, client, providers=providers, permute=not args.no_permute, deep=not args.no_deep,
                    allow_write=args.allow_write, account=args.account, log=log_fn,
                )
                findings = cloud_buckets.bucket_findings(report, ",".join(names))
                return _emit_osint(args, report, findings, title="OSINT Cloud Buckets")
            if args.osint_cmd == "intel":
                kind = args.intel_type
                if kind == "ip":
                    report = await intel.run_ip_intel(client, args.value, deep=args.deep, log=log_fn)
                    findings = intel.ip_findings(report, args.value)
                    return _emit_osint(args, report, findings, title="Intel IP")
                if kind == "username":
                    sites = [s.strip() for s in (args.sites or "").split(",") if s.strip()] or None
                    report = await intel.run_username_intel(client, args.value, sites=sites, log=log_fn)
                    findings = intel.username_findings(report, args.value)
                    return _emit_osint(args, report, findings, title="Intel Username")
                if kind == "phone":
                    report = intel.run_phone_intel(args.value)
                    findings = intel.phone_findings(report, args.value)
                    return _emit_osint(args, report, findings, title="Intel Nomor Telepon")
        finally:
            try:
                await client.aclose()
            except Exception:  # noqa: BLE001
                pass
        return 2

    return asyncio.run(_run())


# ---------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------
def cmd_monitor(args: argparse.Namespace) -> int:
    from .modules.monitor import alerts, scheduler

    db.init_db()
    if args.mon_cmd == "add":
        try:
            mid = scheduler.add_monitor(
                args.engagement, target=args.target or None, profile=args.profile,
                interval=args.interval, notify_severity=args.notify_severity,
                channels=args.notify or "", enabled=not args.disabled,
            )
        except ValueError as exc:
            _err(f"Gagal menambah monitor: {exc}")
            return 2
        m = scheduler.get_monitor(mid)
        _out(f"✓ Monitor #{mid} ditambahkan untuk engagement '{args.engagement}' (interval {m.get('interval') if m else args.interval}).")
        _out("Jadwalkan lewat cron/systemd timer/Termux job: `goodseye monitor run-due` (atau menu 9 di CLI interaktif).")
        return 0
    if args.mon_cmd == "list":
        rows = scheduler.list_monitors()
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Belum ada monitor.")
            return 0
        _out(f"{'ID':<4} {'ENGAGEMENT':<18} {'PROFIL':<20} {'INTERVAL':<10} {'SEV':<8} {'AKTIF':<6} {'BERIKUTNYA':<22} CHANNELS")
        for r in rows:
            _out(
                f"{r['id']:<4} {r.get('engagement') or '':<18} {r.get('profile') or '':<20} "
                f"{str(r.get('interval') or ''):<10} {str(r.get('notify_severity') or ''):<8} "
                f"{_bool_text(bool(r.get('enabled'))):<6} {str(r.get('next_run') or '-'):<22} {r.get('channels') or '-'}"
            )
        return 0
    if args.mon_cmd == "remove":
        if not scheduler.remove_monitor(args.id):
            _err(f"Monitor #{args.id} tidak ditemukan.")
            return 1
        _out(f"✓ Monitor #{args.id} dihapus.")
        return 0
    if args.mon_cmd in ("enable", "disable"):
        enabled = args.mon_cmd == "enable"
        if not scheduler.set_monitor_enabled(args.id, enabled):
            _err("Monitor tidak ditemukan.")
            return 1
        _out(f"✓ Monitor #{args.id} {'diaktifkan' if enabled else 'dinonaktifkan'}.")
        return 0
    if args.mon_cmd == "run":
        if not scheduler.get_monitor(args.id):
            _err("Monitor tidak ditemukan.")
            return 1

        async def _run_one() -> dict[str, Any]:
            return await scheduler.run_monitor(args.id, notify=not args.no_notify, log_fn=lambda m: _err(m))

        res = asyncio.run(_run_one())
        if args.json:
            _print_json(res)
        else:
            _out(json.dumps(res, ensure_ascii=False, indent=2, default=str))
        return 0 if res.get("ok", True) else 1
    if args.mon_cmd == "run-due":

        async def _run_due() -> list[dict[str, Any]]:
            return await scheduler.run_due_monitors(
                limit=args.limit, notify=not args.no_notify, log_fn=lambda m: _err(m),
            )

        res = asyncio.run(_run_due())
        if args.json:
            _print_json(res)
        else:
            if not res:
                _out("Tidak ada monitor yang jatuh tempo.")
            for item in res:
                _out(
                    f"Monitor #{item.get('monitor_id', '?')}: status={item.get('status') or item.get('scan_status') or '-'} "
                    f"scan={item.get('scan_id', '-')} perubahan={item.get('changes', 0)}"
                )
            if res and not args.json:
                _out(json.dumps(res, ensure_ascii=False, indent=2, default=str))
        return 0
    if args.mon_cmd == "alerts":
        # daftar kanal notifikasi (public/masked)
        rows = alerts.list_channels(public=True)
        _print_json(rows)
        return 0
    return 2


# ---------------------------------------------------------------------------
# Templates
# ---------------------------------------------------------------------------
def cmd_templates(args: argparse.Namespace) -> int:
    from .plugins.loader import get_store

    db.init_db()
    store = get_store()
    store.load_all(sync_db=True, force=True)
    if args.tpl_cmd == "list":
        tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
        rows = store.list_templates(tags=tags or None, severity=args.severity, enabled_only=args.enabled_only, include_source=True)
        if args.json:
            _print_json(rows)
            return 0
        if not rows:
            _out("Tidak ada template yang cocok.")
            return 0
        _out(f"{'ID':<34} {'SEV':<8} {'AKTIF':<6} {'SUMBER':<8} {'TAGS':<34} NAMA")
        for r in rows:
            _out(
                f"{r['id']:<34} {str(r.get('severity') or ''):<8} {_bool_text(bool(r.get('enabled'))):<6} "
                f"{str(r.get('source') or ''):<8} {','.join(r.get('tags') or [])[:34]:<34} {r.get('name') or ''}"
            )
        _out("")
        _out(f"Total: {len(rows)} template · {len(store.errors())} file bermasalah")
        return 0
    if args.tpl_cmd == "validate":
        ok, errs, tpl = store.validate_file(args.file)
        if args.json:
            _print_json({"ok": ok, "errors": errs, "template": tpl})
            return 0 if ok else 1
        if ok and tpl:
            info = tpl.get("info") or {}
            _out(f"✓ Template valid: {tpl.get('id')} — {info.get('name')} (severity {info.get('severity')}, {len(tpl.get('requests') or [])} request)")
            return 0
        _out(f"✗ Template tidak valid: {args.file}")
        for e in errs:
            _out(f"  - {e}")
        return 1
    if args.tpl_cmd == "import":
        src = args.source
        try:
            if src.startswith(("http://", "https://")):
                res = store.import_url(src)
                _out(f"✓ Template diimpor dari URL: {res.get('id')} — {res.get('name')}")
            elif Path(src).is_dir():
                _out("Impor direktori belum didukung; impor file atau ZIP.")
                return 2
            elif str(src).lower().endswith(".zip"):
                results = store.import_zip_bytes(Path(src).read_bytes())
                for res in results:
                    _out(f"✓ {res.get('id')} — {res.get('name')}")
                _out(f"Total {len(results)} template diimpor.")
            else:
                res = store.import_file(src)
                _out(f"✓ Template diimpor: {res.get('id')} — {res.get('name')} → {res.get('path')}")
        except Exception as exc:  # noqa: BLE001
            _err(f"Gagal mengimpor template: {exc}")
            return 1
        return 0
    if args.tpl_cmd in ("enable", "disable"):
        ok = store.set_enabled(args.template_id, args.tpl_cmd == "enable")
        if not ok:
            _err(f"Template '{args.template_id}' tidak ditemukan.")
            return 1
        _out(f"✓ Template '{args.template_id}' {'diaktifkan' if args.tpl_cmd == 'enable' else 'dinonaktifkan'}.")
        return 0
    return 2


# ---------------------------------------------------------------------------
# Source / code scan
# ---------------------------------------------------------------------------
def cmd_code_scan(args: argparse.Namespace) -> int:
    from .modules.source import scan_repo as sr

    db.init_db()
    langs_raw = (args.lang or "auto").strip().lower()
    languages: list[str] | None = None
    if langs_raw not in ("auto", "semua", "all", ""):
        languages = [x.strip() for x in langs_raw.replace("+", ",").split(",") if x.strip()]
        alias = {"js": "javascript", "ts": "typescript", "py": "python", "go": "golang", "golang": "golang"}
        languages = [alias.get(x, x) for x in languages]
    include_sca = bool(args.sca) and not args.no_sca
    exclude = {d.strip() for d in (args.exclude or "").split(",") if d.strip()} or None
    log_fn = (lambda m: _err(m)) if args.json else (lambda m: _out(m))

    async def _go() -> dict[str, Any]:
        return await sr.scan_repo(
            args.target, languages=languages, include_secrets=not args.no_secrets,
            include_history=not args.no_history, include_sca=include_sca,
            exclude_dirs=exclude, max_files=args.max_files, osv_query=include_sca, log=log_fn,
        )

    report = asyncio.run(_go())
    as_dict = sr.report_to_dict(report)
    findings = report.get("findings") or []
    lang_label = ",".join(sorted((report.get("languages") or {}).keys())) or "auto"
    try:
        row_id = sr.persist_code_scan(None, str(report.get("target") or args.target), lang_label, len(findings), as_dict)
    except Exception as exc:  # noqa: BLE001
        _err(f"Peringatan: gagal menyimpan hasil code scan: {exc}")
        row_id = None
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(as_dict, ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    if args.json:
        _print_json(as_dict)
        return 0
    _out("── Source Review (SAST-lite + Secret + SCA) ──")
    _out(f"Target       : {report.get('target')}")
    _out(f"File dipindai: {report.get('files_scanned')} · Bahasa: {report.get('languages') or '{}'}")
    _out(f"SAST match   : {len(report.get('matches') or [])} · Secret: {len(report.get('secret_matches') or [])}")
    sca = report.get("sca")
    if sca:
        _out(f"SCA          : {sca.get('package_count', 0)} paket · {len(sca.get('results') or [])} kerentanan" + (f" · error: {sca.get('error')}" if sca.get("error") else ""))
    if report.get("errors"):
        _out("Error:")
        for e in report["errors"]:
            _out(f"  - {e}")
    if args.out:
        _out(f"JSON disimpan: {args.out}")
    if row_id:
        _out(f"Tersimpan di code_scans id {row_id}.")
    _out("")
    _out("Temuan:")
    _print_findings(findings, evidence_lines=3)
    return 0


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------
def cmd_profiles(args: argparse.Namespace) -> int:
    from .core.profiles import list_profiles

    db.init_db()
    items = list_profiles()
    if args.json:
        _print_json(items)
        return 0
    _out(f"{'PROFIL':<20} {'TARGET':<18} {'SCOPE':<6} LANGKAH")
    for p in items:
        _out(f"{p['name']:<20} {p['target']:<18} {_bool_text(p['needs_scope']):<6} {' → '.join(p['steps'])}")
    _out("")
    for p in items:
        _out(f"• {p['name']} — {p['description']}")
    return 0


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    from .core.profiles import DEFAULT_PROFILE

    parser = argparse.ArgumentParser(
        prog="goodseye",
        description=f"{APP_NAME} — toolkit security testing / bug bounty modular. {CREDIT}.",
        epilog=(
            "Contoh: goodseye (CLI interaktif) · goodseye scope add --engagement demo --target example.com "
            "· goodseye scan https://example.com --profile web-full --scope example.com "
            "· goodseye nik scan --nik 3201011505900001 --name \"Budi\""
        ),
    )
    parser.add_argument("--version", "-V", action="version", version=f"{APP_NAME} {__version__} ({CREDIT})")
    sub = parser.add_subparsers(dest="command", metavar="PERINTAH")

    # init
    p = sub.add_parser("init", help="Inisialisasi database & user admin pertama")
    p.add_argument("--username", default="geng", help="Username admin (default: geng)")
    p.add_argument("--password", default=None, help="Password admin (min. 12 karakter; hindari argumen di perangkat bersama)")
    p.add_argument("--no-2fa", action="store_true", help="Jangan tawarkan setup 2FA saat inisialisasi")
    p.set_defaults(func=cmd_init)

    # shell (CLI interaktif)
    p = sub.add_parser(
        "shell",
        aliases=["menu", "cli"],
        help="Buka CLI interaktif Goods Eye (menu bernomor + perintah langsung)",
    )
    p.set_defaults(func=cmd_shell)

    # reset-password
    p = sub.add_parser("reset-password", help="Reset password dari mesin lokal (tanpa email)")
    p.add_argument("--username", default=None, help="Username (default: user pertama)")
    p.add_argument("--password", default=None, help="Password baru (atau env GOODSEYE_PASSWORD)")
    p.add_argument("--disable-2fa", action="store_true", help="Nonaktifkan 2FA sekaligus")
    p.set_defaults(func=cmd_reset_password)

    # scope
    p = sub.add_parser("scope", help="Kelola scope allowlist per engagement")
    sc = p.add_subparsers(dest="scope_cmd", required=True)
    sp = sc.add_parser("add", help="Tambah aturan scope")
    sp.add_argument("--engagement", required=True)
    sp.add_argument("--target", default=None)
    sp.add_argument("--type", default=None, choices=["domain", "wildcard", "ip", "cidr", "url"])
    sp.set_defaults(func=cmd_scope)
    sp = sc.add_parser("list", help="Tampilkan aturan scope")
    sp.add_argument("--engagement", default=None)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_scope)
    sp = sc.add_parser("remove", help="Hapus aturan scope")
    sp.add_argument("id", type=int)
    sp.set_defaults(func=cmd_scope)

    # recon
    p = sub.add_parser("recon", help="Recon cepat (DNS, WHOIS/RDAP, subdomain, takeover, Wayback, robots)")
    p.add_argument("target")
    _add_scan_option_flags(p)
    p.set_defaults(func=cmd_recon)

    # scan
    p = sub.add_parser("scan", help="Jalankan scan dengan profil tertentu")
    p.add_argument("target", nargs="?", default="", help="Target (domain/URL/IP) atau NIK untuk profil nik-scan")
    p.add_argument("--profile", default=DEFAULT_PROFILE, help=f"Scan profile (default: {DEFAULT_PROFILE})")
    p.add_argument("--nik", action="append", default=[], help="NIK untuk profil nik-scan (boleh berulang)")
    p.add_argument("--name", default="", help="Label nama untuk --nik tunggal (bukan hasil lookup)")
    p.add_argument("--file", default=None, help="File CSV/TSV/TXT berisi NIK,Nama untuk profil nik-scan")
    _add_scan_option_flags(p)
    p.set_defaults(func=cmd_scan)

    # profiles
    p = sub.add_parser("profiles", help="Daftar scan profile yang tersedia")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_profiles)

    # report
    p = sub.add_parser("report", help="Buat laporan scan (HTML/JSON/Markdown)")
    p.add_argument("scan_id", type=int)
    p.add_argument("--format", "-f", default="html", choices=["html", "json", "md", "markdown"], help="Format laporan (default: html)")
    p.add_argument("--out-dir", default=None, help="Direktori output (default: ~/.goodseye/reports)")
    p.add_argument("--no-assets", action="store_true", help="Jangan sertakan aset")
    p.add_argument("--no-diff", action="store_true", help="Jangan sertakan diff")
    p.add_argument("--stdout", action="store_true", help="Cetak konten laporan ke stdout")
    p.set_defaults(func=cmd_report)

    # diff
    p = sub.add_parser("diff", help="Bandingkan snapshot aset dua scan")
    p.add_argument("--engagement", default="")
    p.add_argument("--from", dest="from_scan", type=int, default=None, help="Scan ID lama")
    p.add_argument("--to", dest="to_scan", type=int, default=None, help="Scan ID baru")
    p.add_argument("--format", "-f", default=None, choices=["html", "json", "md"], help="Opsional: buat laporan diff dengan format ini")
    p.add_argument("--out-dir", default=None)
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_diff)

    # auth-profile
    p = sub.add_parser("auth-profile", help="Kelola auth profile terenkripsi (bearer, cookie, basic, form, oauth2)")
    ap = p.add_subparsers(dest="ap_cmd", required=True)
    ap_add = ap.add_parser("add", help="Tambah/ubah auth profile")
    ap_add.add_argument("name")
    ap_add.add_argument("--bearer", default=None, help="Token Bearer")
    ap_add.add_argument("--api-key", default=None, help="Nilai API key")
    ap_add.add_argument("--basic", default=None, metavar="USER:PASS", help="Basic auth")
    ap_add.add_argument("--cookie", default=None, help='Cookie mentah, mis. "session=abc; lain=def"')
    ap_add.add_argument("--header", action="append", default=[], metavar="NAMA: NILAI", help="Header kustom (boleh berulang)")
    ap_add.add_argument("--header-name", default=None, help="Nama header untuk --bearer/--api-key")
    ap_add.add_argument("--prefix", default=None, help='Prefix token bearer (default "Bearer "; kosongkan dengan --prefix "")')
    ap_add.add_argument("--query-param", default=None, help="Nama query param untuk --api-key")
    ap_add.add_argument("--form-login", default=None, metavar="URL", help="URL login untuk form login")
    ap_add.add_argument("--username", default=None)
    ap_add.add_argument("--password", default=None)
    ap_add.add_argument("--user-field", default=None)
    ap_add.add_argument("--pass-field", default=None)
    ap_add.add_argument("--extra-field", action="append", default=[], metavar="K=V")
    ap_add.add_argument("--fail-text", default=None)
    ap_add.add_argument("--token-field", default=None, help="Field JSON respons berisi token (opsional)")
    ap_add.add_argument("--token-header", default=None)
    ap_add.add_argument("--content-type", default=None, choices=["form", "json"])
    ap_add.add_argument("--oauth2-token-url", default=None)
    ap_add.add_argument("--client-id", default=None)
    ap_add.add_argument("--client-secret", default=None)
    ap_add.add_argument("--oauth-scope", default=None)
    ap_add.add_argument("--client-auth", default=None, choices=["body", "basic"])
    ap_add.set_defaults(func=cmd_auth_profile)
    ap_l = ap.add_parser("list", help="Daftar auth profile (secret masked)")
    ap_l.add_argument("--json", action="store_true")
    ap_l.set_defaults(func=cmd_auth_profile)
    ap_r = ap.add_parser("remove", help="Hapus auth profile")
    ap_r.add_argument("name")
    ap_r.set_defaults(func=cmd_auth_profile)

    # oob
    p = sub.add_parser("oob", help="Kelola Out-of-Band (Interactsh/callback)")
    oo = p.add_subparsers(dest="oob_cmd", required=True)
    op = oo.add_parser("status", help="Status provider & session OOB")
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_oob)
    op = oo.add_parser("sessions", help="Daftar OOB session")
    op.add_argument("--active", action="store_true", help="Hanya session yang masih terbuka")
    op.add_argument("--limit", type=int, default=50)
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_oob)
    op = oo.add_parser("interactions", help="Daftar interaksi OOB (detail terenkripsi)")
    op.add_argument("--session", type=int, default=None)
    op.add_argument("--limit", type=int, default=100)
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_oob)
    op = oo.add_parser("test", help="Tes registrasi & polling callback")
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_oob)
    op = oo.add_parser("close", help="Tutup OOB session")
    op.add_argument("id", type=int)
    op.set_defaults(func=cmd_oob)

    # osint
    p = sub.add_parser("osint", help="OSINT: email/breach, GitHub secrets, cloud buckets, intel")
    os_ = p.add_subparsers(dest="osint_cmd", required=True)
    op = os_.add_parser("email", help="Email discovery, validasi MX, breach opsional")
    op.add_argument("--domain", default=None)
    op.add_argument("--url", default=None, help="Base URL untuk scraping halaman publik")
    op.add_argument("--names", default="", help="Nama untuk generate kandidat email (pisahkan koma)")
    op.add_argument("--breach", action="store_true", help="Cek breach (butuh API key HIBP di Settings)")
    op.add_argument("--smtp-probe", action="store_true", help="Probe SMTP RCPT (off by default)")
    op.add_argument("--gravatar", action="store_true", help="Cek Gravatar")
    op.add_argument("--github-org", default=None)
    op.add_argument("--github-repo", default=None)
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_osint)

    op = os_.add_parser("github", help="Secret scanning repo/org GitHub")
    op.add_argument("--org", default=None)
    op.add_argument("--repo", default=None, help="owner/repo")
    op.add_argument("--query", default=None, help="Kata kunci pencarian repo")
    op.add_argument("--code-query", default=None, help="GitHub code search (butuh token)")
    op.add_argument("--token", default=None, help="Token GitHub (default: env GH_TOKEN / Settings)")
    op.add_argument("--no-scan-js", action="store_true", help="Jangan ambil file JS di repo")
    op.add_argument("--max-repos", type=int, default=5)
    op.add_argument("--verify", action="store_true", help="Liveness check token (read-only, opt-in)")
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_osint)

    op = os_.add_parser("buckets", help="Enumerasi cloud bucket publik (read-only)")
    op.add_argument("--name", action="append", required=True, help="Kata kunci nama bucket (boleh berulang)")
    op.add_argument("--providers", default=None, help="Comma: aws,gcs,azure,do,b2,r2")
    op.add_argument("--no-permute", action="store_true")
    op.add_argument("--no-deep", action="store_true", help="Lewati cek izin tambahan")
    op.add_argument("--allow-write", action="store_true", help="Uji izin tulis non-destruktif (opt-in)")
    op.add_argument("--account", default=None, help="Akun untuk Azure/R2")
    op.add_argument("--json", action="store_true")
    op.set_defaults(func=cmd_osint)

    op = os_.add_parser("intel", help="Intel IP / username / nomor telepon")
    isub = op.add_subparsers(dest="intel_type", required=True)
    ip = isub.add_parser("ip", help="Intel alamat IP")
    ip.add_argument("value")
    ip.add_argument("--deep", action="store_true")
    ip.add_argument("--json", action="store_true")
    ip.set_defaults(func=cmd_osint)
    iu = isub.add_parser("username", help="Cek username di situs publik")
    iu.add_argument("value")
    iu.add_argument("--sites", default=None, help="Filter nama situs (comma)")
    iu.add_argument("--json", action="store_true")
    iu.set_defaults(func=cmd_osint)
    iph = isub.add_parser("phone", help="Parsing nomor telepon (negara, operator, tipe)")
    iph.add_argument("value")
    iph.add_argument("--json", action="store_true")
    iph.set_defaults(func=cmd_osint)

    on = os_.add_parser("nik", help="Alias: lihat `goodseye nik`")
    nsub = on.add_subparsers(dest="nik_cmd", required=True)
    ns = nsub.add_parser("scan", help="Analisis batch NIK (offline)")
    ns.add_argument("entries", nargs="*")
    ns.add_argument("--nik", action="append", default=[])
    ns.add_argument("--name", default="")
    ns.add_argument("--file", default=None)
    ns.add_argument("--json", action="store_true")
    ns.add_argument("--csv", action="store_true")
    ns.add_argument("--out", default=None)
    ns.set_defaults(func=cmd_osint)
    nr = nsub.add_parser("regions", help="Cari kode wilayah Kemendagri")
    nr.add_argument("--query", "-q", default="")
    nr.add_argument("--limit", type=int, default=50)
    nr.add_argument("--json", action="store_true")
    nr.set_defaults(func=cmd_osint)

    # nik (top-level)
    p = sub.add_parser("nik", help="Analisis NIK Indonesia offline (struktur, wilayah, lahir, gender)")
    nk = p.add_subparsers(dest="nik_cmd", required=True)
    ns = nk.add_parser("scan", help="Scan satu/banyak NIK (offline, tanpa lookup nama)")
    ns.add_argument("entries", nargs="*", help="NIK atau 'NIK,Nama' / 'Nama,NIK'")
    ns.add_argument("--nik", action="append", default=[], help="NIK (boleh berulang)")
    ns.add_argument("--name", default="", help="Label nama untuk --nik tunggal (bukan hasil lookup)")
    ns.add_argument("--file", default=None, help="File CSV/TSV/TXT berisi NIK,Nama")
    ns.add_argument("--json", action="store_true", help="Keluarkan JSON")
    ns.add_argument("--csv", action="store_true", help="Keluarkan CSV")
    ns.add_argument("--out", default=None, help="Tulis hasil (JSON/CSV/teks) ke file")
    ns.set_defaults(func=cmd_nik)
    nr = nk.add_parser("regions", help="Cari kode wilayah Kemendagri (provinsi/kab-kota/kecamatan)")
    nr.add_argument("--query", "-q", default="", help="Nama atau kode wilayah")
    nr.add_argument("--limit", type=int, default=50)
    nr.add_argument("--json", action="store_true")
    nr.set_defaults(func=cmd_nik)

    # monitor
    p = sub.add_parser("monitor", help="Monitoring aset terjadwal & alert")
    mn = p.add_subparsers(dest="mon_cmd", required=True)
    mp = mn.add_parser("add", help="Tambah monitor")
    mp.add_argument("--engagement", required=True)
    mp.add_argument("--target", default=None, help="Target spesifik (default: domain engagement)")
    mp.add_argument("--profile", default="bugbounty-default")
    mp.add_argument("--interval", default="24h", help="Interval: 30m, 6h, 24h, 7d, atau detik")
    mp.add_argument("--notify", action="append", default=[], help="Kanal/tipe notifikasi: telegram, discord, slack, webhook, smtp, atau nama kanal")
    mp.add_argument("--notify-severity", default="medium", choices=["info", "low", "medium", "high", "critical"])
    mp.add_argument("--disabled", action="store_true")
    mp.set_defaults(func=cmd_monitor)
    mp = mn.add_parser("list", help="Daftar monitor")
    mp.add_argument("--json", action="store_true")
    mp.set_defaults(func=cmd_monitor)
    mp = mn.add_parser("remove", help="Hapus monitor")
    mp.add_argument("id", type=int)
    mp.set_defaults(func=cmd_monitor)
    for _name in ("enable", "disable"):
        mp = mn.add_parser(_name, help=f"{_name.capitalize()} monitor")
        mp.add_argument("id", type=int)
        mp.set_defaults(func=cmd_monitor)
    mp = mn.add_parser("run", help="Jalankan monitor sekarang")
    mp.add_argument("id", type=int)
    mp.add_argument("--no-notify", action="store_true")
    mp.add_argument("--json", action="store_true")
    mp.set_defaults(func=cmd_monitor)
    mp = mn.add_parser("run-due", help="Jalankan semua monitor yang jatuh tempo (untuk cron)")
    mp.add_argument("--limit", type=int, default=10)
    mp.add_argument("--no-notify", action="store_true")
    mp.add_argument("--json", action="store_true")
    mp.set_defaults(func=cmd_monitor)
    mp = mn.add_parser("alerts", help="Daftar kanal notifikasi (masked)")
    mp.set_defaults(func=cmd_monitor)

    # templates
    p = sub.add_parser("templates", help="Kelola template YAML")
    tp = p.add_subparsers(dest="tpl_cmd", required=True)
    tl = tp.add_parser("list", help="Daftar template")
    tl.add_argument("--tags", default=None, help="Filter tag (pisahkan koma)")
    tl.add_argument("--severity", default=None, choices=["info", "low", "medium", "high", "critical"])
    tl.add_argument("--enabled-only", action="store_true")
    tl.add_argument("--json", action="store_true")
    tl.set_defaults(func=cmd_templates)
    tv = tp.add_parser("validate", help="Validasi file template")
    tv.add_argument("file")
    tv.add_argument("--json", action="store_true")
    tv.set_defaults(func=cmd_templates)
    ti = tp.add_parser("import", help="Impor template dari file/URL/ZIP")
    ti.add_argument("source")
    ti.set_defaults(func=cmd_templates)
    for _name in ("enable", "disable"):
        te = tp.add_parser(_name, help=f"{_name.capitalize()} template")
        te.add_argument("template_id")
        te.set_defaults(func=cmd_templates)

    # code / source
    for _cmd_name, _cmd_help in (
        ("code", "Source review (SAST-lite + secret + SCA)"),
        ("source", "Source review (alias `code scan`)"),
    ):
        cp = sub.add_parser(_cmd_name, help=_cmd_help)
        cs = cp.add_subparsers(dest="code_cmd", required=True)
        sc = cs.add_parser("scan", help="Scan source code (SAST-lite + secret + SCA)")
        sc.add_argument("target", help="Direktori lokal atau URL repo git publik")
        sc.add_argument("--lang", default="auto", help="auto | php,js,ts,go,python (default: auto)")
        sc.add_argument("--sca", action="store_true", default=True, help="SCA via OSV.dev (default: aktif)")
        sc.add_argument("--no-sca", action="store_true", help="Matikan SCA/OSV")
        sc.add_argument("--no-secrets", action="store_true")
        sc.add_argument("--no-history", action="store_true", help="Jangan scan riwayat git")
        sc.add_argument("--exclude", default="", help="Direktori tambahan yang dikecualikan (comma)")
        sc.add_argument("--max-files", type=int, default=2000)
        sc.add_argument("--json", action="store_true")
        sc.add_argument("--out", default=None, help="Simpan hasil JSON ke file")
        sc.set_defaults(func=cmd_code_scan)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    _setup_stdio()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        interactive = (
            sys.stdin.isatty()
            and sys.stdout.isatty()
            and os.environ.get("GOODSEYE_NO_SHELL", "").strip().lower() not in ("1", "true", "yes")
        )
        if interactive:
            return cmd_shell(args)
        _print_banner()
        parser.print_help()
        return 0
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return 2
    try:
        code = func(args)
        return int(code or 0)
    except KeyboardInterrupt:
        _err("\nDibatalkan.")
        return 130
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        _err(f"Error: {type(exc).__name__}: {exc}")
        if os.environ.get("GOODSEYE_DEBUG"):
            import traceback

            traceback.print_exc()
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
