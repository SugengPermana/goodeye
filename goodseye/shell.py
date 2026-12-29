"""Antarmuka CLI interaktif Goods Eye.

Menggantikan dashboard web sebagai antarmuka utama: menu bernomor, ramah layar
HP/Termux, berjalan di Linux/macOS/WSL/Git Bash/Windows, dan tetap bisa
menjalankan perintah ``goodseye`` langsung dari prompt shell.
"""
from __future__ import annotations

import getpass
import json
import os
import shlex
import sys
from typing import Any, Callable, Sequence

from . import APP_NAME, CREDIT, __version__, config, db
from .theme import (
    RESET,
    WHITE,
    WHITE_DIM,
    color_enabled,
    paint,
    print_banner,
    terminal_width,
)

MENU_EXIT = "0"


class _ExitShell(Exception):
    """Sinyal keluar dari submenu (q/quit)."""


def _run_cli(argv: Sequence[str]) -> int:
    """Jalankan perintah CLI Goods Eye di proses yang sama."""
    from .cli import main as cli_main

    try:
        code = cli_main(list(argv))
        return int(code or 0)
    except SystemExit as exc:  # argparse --help / error
        code = exc.code
        if isinstance(code, int):
            return code
        if code:
            print(code)
            return 1
        return 0
    except KeyboardInterrupt:
        print("\nDibatalkan.")
        return 130


def _json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


class GoodsEyeShell:
    def __init__(self, *, input_fn: Callable[[str], str] | None = None) -> None:
        self._input = input_fn or input
        self.color = color_enabled()
        self.width = terminal_width(100)

    # ------------------------------------------------------------------
    # Output helpers (teks di bawah banner: putih)
    # ------------------------------------------------------------------
    def _p(self, text: str = "", *, dim: bool = False) -> str:
        if not self.color:
            return text
        code = WHITE_DIM if dim else WHITE
        return f"{code}{text}{RESET}"

    def out(self, text: str = "", *, dim: bool = False) -> None:
        try:
            print(self._p(text, dim=dim))
        except UnicodeEncodeError:
            print(text.encode("ascii", "replace").decode("ascii"))

    def blank(self) -> None:
        print("")

    def ask(self, prompt: str) -> str:
        try:
            return self._input(self._p(prompt))
        except UnicodeEncodeError:
            return self._input(prompt.encode("ascii", "replace").decode("ascii"))

    def ask_secret(self, prompt: str) -> str:
        if not sys.stdin.isatty() or self._input is not input:
            return self.ask(prompt)
        try:
            return getpass.getpass(self._p(prompt) if self.color else prompt)
        except (EOFError, KeyboardInterrupt):
            return ""

    def ask_default(self, label: str, default: str = "") -> str:
        suffix = f" [{default}]" if default else ""
        raw = self.ask(f"  {label}{suffix}: ").strip()
        return raw if raw else default

    def ask_yes_no(self, label: str, *, default: bool = False) -> bool:
        hint = "Y/n" if default else "y/N"
        raw = self.ask(f"  {label} [{hint}]: ").strip().lower()
        if not raw:
            return default
        return raw in ("y", "ya", "yes", "1", "on", "true")

    def ask_int(self, label: str, default: int | None = None) -> int | None:
        raw = self.ask(f"  {label}: ").strip()
        if not raw:
            return default
        try:
            return int(raw)
        except ValueError:
            self.out("  ! Bukan angka yang valid.", dim=True)
            return default

    def pause(self) -> None:
        try:
            self.ask("\n  Tekan ENTER untuk lanjut...")
        except (EOFError, KeyboardInterrupt):
            pass

    def section(self, title: str) -> None:
        line = "─" * max(20, min(self.width - 2, 74))
        self.blank()
        self.out(line, dim=True)
        self.out(f"  {title}")
        self.out(line, dim=True)

    def dump_json(self, value: Any) -> None:
        self.out(_json_text(value))

    # ------------------------------------------------------------------
    # Entry point
    # ------------------------------------------------------------------
    def run(self) -> int:
        db.init_db()
        self._print_home()
        while True:
            try:
                raw = self.ask("\ngoodseye ❯ ").strip()
            except KeyboardInterrupt:
                self.out("\n  (Ctrl+C — ketik 0 lalu ENTER untuk keluar)")
                continue
            except EOFError:
                self.out("\n  Sampai jumpa. Goods Eye · Developed by Geng")
                return 0
            if not raw:
                continue
            low = raw.lower()
            if low in ("0", "q", "quit", "exit", "keluar"):
                self.out("\n  Sampai jumpa. Goods Eye · Developed by Geng")
                return 0
            if low in ("m", "menu", "b", "back"):
                self._print_home_menu()
                continue
            if low in ("help", "?"):
                _run_cli(["--help"])
                continue
            if low in ("banner",):
                self._print_banner_block()
                continue
            if low in ("clear", "cls"):
                self._clear()
                self._print_banner_block()
                self._print_home_menu()
                continue
            if raw.isdigit():
                self._dispatch_main(raw)
                continue
            self._run_raw_command(raw)

    def _clear(self) -> None:
        try:
            if os.name == "nt":
                os.system("cls")
            else:
                sys.stdout.write("\033[2J\033[H")
                sys.stdout.flush()
        except Exception:  # noqa: BLE001
            pass

    def _print_banner_block(self) -> None:
        print_banner(stream=sys.stdout, width=self.width, color=self.color)
        self.blank()

    def _banner_and_status_lines(self) -> list[str]:
        users = db.query("SELECT username, totp_enabled FROM users ORDER BY id")
        if users:
            u = users[0]
            user_line = f"{u.get('username')} (admin" + (", 2FA aktif)" if u.get("totp_enabled") else ")")
        else:
            user_line = "belum ada admin (opsional untuk CLI)"
        scans = db.query_one("SELECT COUNT(*) AS n FROM scans") or {"n": 0}
        findings = db.query_one("SELECT COUNT(*) AS n FROM findings") or {"n": 0}
        scopes = db.query_one("SELECT COUNT(*) AS n FROM scopes") or {"n": 0}
        return [
            f"  Data    : {config.data_dir()}",
            f"  User    : {user_line}",
            f"  Statistik: {scans.get('n', 0)} scan · {findings.get('n', 0)} temuan · {scopes.get('n', 0)} scope",
            "  Mode    : CLI interaktif (tanpa dashboard web) · Neon Green / White",
            "  Tip     : ketik nomor menu, atau langsung perintah (mis. scan example.com --profile web-full --scope example.com)",
        ]

    def _print_home(self) -> None:
        self._print_banner_block()
        for line in self._banner_and_status_lines():
            self.out(line)
        self._print_home_menu()

    def _print_home_menu(self) -> None:
        self.section("MENU UTAMA")
        items = [
            ("1", "Scan & Recon"),
            ("2", "Source Code Review (SAST / Secret / SCA)"),
            ("3", "NIK Analyzer (offline)"),
            ("4", "Scope & Engagement"),
            ("5", "Riwayat Scan, Temuan & Aset"),
            ("6", "Laporan & Diff"),
            ("7", "Template YAML"),
            ("8", "OOB / Callback"),
            ("9", "Monitoring & Alert"),
            ("10", "Auth Profiles"),
            ("11", "OSINT & Intel"),
            ("12", "Utilitas (Encode / JWT / Hash / Dork)"),
            ("13", "Pengaturan"),
            ("14", "Profil Scan"),
            ("15", "Akun & Inisialisasi"),
            ("0", "Keluar"),
        ]
        if self.width >= 72:
            half = (len(items) + 1) // 2
            left, right = items[:half], items[half:]
            left_w = max(len(f"[{k}] {label}") for k, label in left) + 3
            for i in range(half):
                k, label = left[i]
                line = f"  [{k:>2}] {label:<{left_w - 6}}"
                if i < len(right):
                    rk, rlabel = right[i]
                    line += f"   [{rk:>2}] {rlabel}"
                self.out(line.rstrip())
        else:
            for k, label in items:
                self.out(f"  [{k:>2}] {label}")

    # ------------------------------------------------------------------
    # Dispatch
    # ------------------------------------------------------------------
    def _dispatch_main(self, raw: str) -> None:
        routes: dict[str, Callable[[], None]] = {
            "1": self._menu_scan,
            "2": self._menu_code,
            "3": self._menu_nik,
            "4": self._menu_scope,
            "5": self._menu_history,
            "6": self._menu_report,
            "7": self._menu_templates,
            "8": self._menu_oob,
            "9": self._menu_monitor,
            "10": self._menu_auth_profiles,
            "11": self._menu_osint,
            "12": self._menu_utils,
            "13": self._menu_settings,
            "14": self._show_profiles,
            "15": self._menu_account,
        }
        fn = routes.get(raw.lstrip("0") or raw)
        if fn is None:
            self.out("  ! Nomor menu tidak dikenal. Ketik m untuk melihat menu.", dim=True)
            return
        try:
            fn()
        except _ExitShell:
            self._print_home()
        except KeyboardInterrupt:
            self.out("\n  Dibatalkan.")
        except EOFError:
            self._print_home()
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! Error: {type(exc).__name__}: {exc}", dim=True)
            self.pause()

    def _run_raw_command(self, raw: str) -> None:
        text = raw.strip()
        if text.startswith("goodseye "):
            text = text[len("goodseye "):].strip()
        try:
            tokens = shlex.split(text)
        except ValueError as exc:
            self.out(f"  ! Perintah tidak valid: {exc}", dim=True)
            return
        if not tokens:
            return
        if tokens[0] in ("shell", "tui"):
            self.out("  Sudah berada di CLI interaktif.", dim=True)
            return
        if tokens[0] == "web":
            self.out("  ! Mode dashboard web sudah dipensiunkan. Gunakan CLI interaktif ini.", dim=True)
            return
        code = _run_cli(tokens)
        if code not in (0,):
            self.out(f"  (exit code {code})", dim=True)
        self.pause()

    def _submenu(
        self,
        title: str,
        options: Sequence[tuple[str, str, Callable[[], None]]],
        intro: str = "",
    ) -> None:
        while True:
            self.section(title)
            if intro:
                self.out(f"  {intro}", dim=True)
                self.blank()
            for key, label, _ in options:
                self.out(f"  [{key}] {label}")
            self.out("  [0] Kembali")
            try:
                choice = self.ask("\n  Pilih ❯ ").strip().lower()
            except KeyboardInterrupt:
                self.out("\n  (dibatalkan)")
                continue
            except EOFError:
                raise _ExitShell() from None
            if choice in ("0", "b", "kembali", "..", "back"):
                return
            if choice in ("q", "quit", "exit"):
                raise _ExitShell()
            if not choice:
                continue
            for key, _, action in options:
                if choice == key.lower():
                    try:
                        action()
                    except KeyboardInterrupt:
                        self.out("\n  Dibatalkan.")
                    except _ExitShell:
                        raise
                    except Exception as exc:  # noqa: BLE001
                        self.out(f"  ! Error: {type(exc).__name__}: {exc}", dim=True)
                        self.pause()
                    break
            else:
                self.out("  ! Pilihan tidak dikenal.", dim=True)

    # ------------------------------------------------------------------
    # 1. Scan & Recon
    # ------------------------------------------------------------------
    def _menu_scan(self) -> None:
        self._submenu(
            "SCAN & RECON",
            [
                ("1", "Scan target dengan profil", self._scan_target),
                ("2", "Recon cepat (recon-fast)", self._recon_quick),
                ("3", "Lihat daftar profil scan", self._show_profiles),
                ("4", "Scan NIK (offline, tanpa lookup nama)", self._nik_scan),
            ],
            intro="Scope allowlist wajib: isi Engagement yang sudah punya scope, atau Scope tambahan.",
        )

    def _choose_profile(self) -> str:
        from .core.profiles import DEFAULT_PROFILE, list_profiles

        items = list_profiles(include_nik=False)
        self.out("  Profil tersedia:")
        for idx, p in enumerate(items, 1):
            self.out(f"    {idx:>2}. {p['name']:<18} {p['description']}")
        self.blank()
        raw = self.ask_default("Profil (nama atau nomor)", DEFAULT_PROFILE).strip()
        if raw.isdigit():
            idx = int(raw)
            if 1 <= idx <= len(items):
                return str(items[idx - 1]["name"])
            return DEFAULT_PROFILE
        return raw.lower()

    def _scope_args_interactive(self, *, ask_auth: bool = False) -> list[str] | None:
        engagement = self.ask_default("Engagement (opsional)", "").strip()
        scope = self.ask_default("Scope tambahan, pisahkan koma (opsional)", "").strip()
        args: list[str] = []
        if engagement:
            args += ["--engagement", engagement]
        if scope:
            args += ["--scope", scope]
        if ask_auth:
            authp = self.ask_default("Auth profile (opsional)", "").strip()
            if authp:
                args += ["--auth-profile", authp]
        if not engagement and not scope:
            self.out("  ! Isi minimal Engagement atau Scope tambahan (deny by default).", dim=True)
            self.pause()
            return None
        return args

    def _scan_target(self) -> None:
        profile = self._choose_profile()
        target = self.ask_default("Target (domain / URL / IP)", "").strip()
        if not target:
            self.out("  ! Target wajib diisi.", dim=True)
            self.pause()
            return
        scope_args = self._scope_args_interactive(ask_auth=True)
        if scope_args is None:
            return
        argv = ["scan", target, "--profile", profile, *scope_args]
        self.blank()
        self.out(f"  ▶ goodseye {' '.join(shlex.quote(a) for a in argv)}", dim=True)
        self.blank()
        _run_cli(argv)
        self.pause()

    def _recon_quick(self) -> None:
        target = self.ask_default("Target domain / URL", "").strip()
        if not target:
            self.out("  ! Target wajib diisi.", dim=True)
            self.pause()
            return
        scope_args = self._scope_args_interactive(ask_auth=False)
        if scope_args is None:
            return
        argv = ["recon", target, *scope_args]
        self.blank()
        _run_cli(argv)
        self.pause()

    def _show_profiles(self) -> None:
        self.section("PROFIL SCAN")
        _run_cli(["profiles"])
        self.pause()

    # ------------------------------------------------------------------
    # 2. Source code review
    # ------------------------------------------------------------------
    def _menu_code(self) -> None:
        while True:
            self.section("SOURCE CODE REVIEW (SAST / Secret / SCA)")
            self.out("  [1] Scan source code")
            self.out("  [0] Kembali")
            try:
                choice = self.ask("\n  Pilih ❯ ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return
            if choice in ("0", "b", "kembali", ""):
                return
            if choice == "1":
                self._code_scan()
            else:
                self.out("  ! Pilihan tidak dikenal.", dim=True)

    def _code_scan(self) -> None:
        target = self.ask_default("Direktori lokal / URL repo git", ".").strip()
        if not target:
            self.out("  ! Target wajib diisi.", dim=True)
            self.pause()
            return
        lang = self.ask_default("Bahasa (auto/php/js/ts/go/python)", "auto").strip()
        sca = self.ask_yes_no("Aktifkan SCA via OSV.dev? (butuh internet)", default=False)
        secrets = self.ask_yes_no("Scan secret?", default=True)
        history = self.ask_yes_no("Scan riwayat git?", default=True)
        argv = ["code", "scan", target, "--lang", lang or "auto"]
        if not sca:
            argv.append("--no-sca")
        if not secrets:
            argv.append("--no-secrets")
        if not history:
            argv.append("--no-history")
        self.blank()
        _run_cli(argv)
        self.pause()

    # ------------------------------------------------------------------
    # 3. NIK offline
    # ------------------------------------------------------------------
    def _menu_nik(self) -> None:
        self._submenu(
            "NIK ANALYZER (OFFLINE)",
            [
                ("1", "Scan NIK (satu / batch via file)", self._nik_scan),
                ("2", "Cari kode wilayah Kemendagri", self._nik_regions),
            ],
            intro="Offline: nama hanya label dari input Anda, bukan hasil lookup NIK.",
        )

    def _nik_scan(self) -> None:
        self.section("NIK SCAN (OFFLINE)")
        self.out("  Catatan: modul ini tidak mencari nama pemilik NIK ke sumber online.", dim=True)
        self.out("  Nama yang diisi hanya label milik Anda sendiri.", dim=True)
        self.blank()
        file_path = self.ask_default("File CSV/TSV/TXT (opsional; kosongkan untuk input langsung)", "").strip()
        argv = ["nik", "scan"]
        if file_path:
            argv += ["--file", file_path]
        else:
            nik = self.ask_default("NIK 16 digit (atau NIK,Nama)", "").strip()
            if not nik:
                self.out("  ! NIK atau file wajib diisi.", dim=True)
                self.pause()
                return
            if "," in nik and " " not in nik.split(",", 1)[0].strip():
                argv.append(nik)
            else:
                argv += ["--nik", nik]
                name = self.ask_default("Label nama (opsional)", "").strip()
                if name:
                    argv += ["--name", name]
        out = self.ask_default("Simpan hasil ke file (opsional)", "").strip()
        if out:
            argv += ["--out", out]
        self.blank()
        _run_cli(argv)
        self.pause()

    def _nik_regions(self) -> None:
        query = self.ask_default("Nama / kode wilayah", "").strip()
        if not query:
            _run_cli(["nik", "regions"])
            self.pause()
            return
        limit = self.ask_default("Batas hasil", "50").strip()
        argv = ["nik", "regions", "-q", query, "--limit", limit or "50"]
        self.blank()
        _run_cli(argv)
        self.pause()

    # ------------------------------------------------------------------
    # 4. Scope & engagement
    # ------------------------------------------------------------------
    def _menu_scope(self) -> None:
        self._submenu(
            "SCOPE & ENGAGEMENT",
            [
                ("1", "Lihat semua scope", self._scope_list),
                ("2", "Tambah scope", self._scope_add),
                ("3", "Hapus scope", self._scope_remove),
                ("4", "Ringkasan engagement", self._scope_summary),
            ],
        )

    def _scope_list(self) -> None:
        eng = self.ask_default("Filter engagement (opsional)", "").strip()
        argv = ["scope", "list"] + (["--engagement", eng] if eng else [])
        _run_cli(argv)
        self.pause()

    def _scope_add(self) -> None:
        eng = self.ask_default("Engagement", "").strip()
        if not eng:
            self.out("  ! Engagement wajib diisi.", dim=True)
            self.pause()
            return
        target = self.ask_default("Target (domain / *.domain / IP / CIDR / URL)", "").strip()
        if not target:
            self.out("  ! Target wajib diisi.", dim=True)
            self.pause()
            return
        kind = self.ask_default("Tipe (auto/domain/wildcard/ip/cidr/url)", "auto").strip().lower()
        argv = ["scope", "add", "--engagement", eng, "--target", target]
        if kind and kind != "auto":
            argv += ["--type", kind]
        _run_cli(argv)
        self.pause()

    def _scope_remove(self) -> None:
        sid = self.ask_int("ID scope yang dihapus")
        if sid is None:
            return
        _run_cli(["scope", "remove", str(sid)])
        self.pause()

    def _scope_summary(self) -> None:
        self.section("RINGKASAN ENGAGEMENT")
        rows = db.query("SELECT engagement, COUNT(*) AS rules FROM scopes GROUP BY engagement ORDER BY engagement")
        if not rows:
            self.out("  Belum ada engagement/scope.")
        else:
            for row in rows:
                eng = row.get("engagement") or "-"
                scans = db.query_one("SELECT COUNT(*) AS n FROM scans WHERE engagement = ?", (eng,)) or {}
                monitors = db.query_one("SELECT COUNT(*) AS n FROM monitors WHERE engagement = ?", (eng,)) or {}
                self.out(
                    f"  {eng:<24} scope={row.get('rules', 0):<4} scan={scans.get('n', 0):<4} monitor={monitors.get('n', 0)}"
                )
        self.pause()

    # ------------------------------------------------------------------
    # 5. History / findings / assets
    # ------------------------------------------------------------------
    def _menu_history(self) -> None:
        self._submenu(
            "RIWAYAT SCAN, TEMUAN & ASET",
            [
                ("1", "Daftar scan terbaru", self._history_scans),
                ("2", "Detail scan (temuan & aset)", self._history_detail),
                ("3", "Cari temuan di semua scan", self._history_search_findings),
                ("4", "Riwayat code scan", self._history_code_scans),
            ],
        )

    def _history_scans(self) -> None:
        self.section("RIWAYAT SCAN")
        limit = self.ask_int("Jumlah scan terbaru", 20) or 20
        rows = db.query(
            "SELECT s.*, "
            "(SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id) AS fcount, "
            "(SELECT COUNT(*) FROM assets a WHERE a.scan_id = s.id) AS acount "
            "FROM scans s ORDER BY s.id DESC LIMIT ?",
            (max(1, min(limit, 200)),),
        )
        if not rows:
            self.out("  Belum ada scan.")
        else:
            for r in rows:
                target = str(r.get("target") or "-")
                if len(target) > 42:
                    target = target[:39] + "..."
                eng = f" · {r.get('engagement')}" if r.get("engagement") else ""
                self.out(
                    f"  #{r['id']:<5} [{str(r.get('status') or '-'):<9}] {str(r.get('profile') or '-'):<18} "
                    f"{target}{eng}  ({r.get('fcount', 0)}F/{r.get('acount', 0)}A)  {r.get('created_at') or ''}"
                )
        self.pause()

    def _history_detail(self) -> None:
        sid = self.ask_int("ID scan")
        if sid is None:
            return
        row = db.query_one("SELECT * FROM scans WHERE id = ?", (sid,))
        if not row:
            self.out(f"  ! Scan #{sid} tidak ditemukan.", dim=True)
            self.pause()
            return
        from .core.findings import list_findings

        self.section(f"DETAIL SCAN #{sid}")
        self.out(f"  Target     : {row.get('target') or '-'}")
        self.out(f"  Profil     : {row.get('profile') or '-'}")
        self.out(f"  Engagement : {row.get('engagement') or '-'}")
        self.out(f"  Status     : {row.get('status') or '-'}")
        self.out(f"  Mulai      : {row.get('started_at') or '-'}")
        self.out(f"  Selesai    : {row.get('finished_at') or '-'}")
        if row.get("error"):
            self.out(f"  Error      : {row.get('error')}")
        findings = list_findings(sid, limit=300)
        assets = db.query(
            "SELECT kind, value, meta_json FROM assets WHERE scan_id = ? ORDER BY id LIMIT 150", (sid,)
        )
        self.out(f"  Temuan     : {len(findings)}")
        self.out(f"  Aset       : {len(assets)}")
        if findings:
            self.out("\n  Temuan:")
            for f in findings:
                self.out(
                    f"    [{str(f.get('severity') or 'info').upper():<8}] {f.get('name') or '-'}  ·  "
                    f"{f.get('module') or '-'}  ·  {f.get('target') or '-'}"
                )
                lines = [ln for ln in str(f.get("evidence") or "").splitlines() if ln.strip()]
                for line in lines[:3]:
                    self.out(f"        {line[:200]}")
                if len(lines) > 3:
                    self.out(f"        … (+{len(lines) - 3} baris evidence)")
        else:
            self.out("  (tidak ada temuan)")
        if assets:
            self.out("\n  Aset:")
            for a in assets[:60]:
                self.out(f"    [{str(a.get('kind') or '-'):<14}] {str(a.get('value') or '')[:180]}")
            if len(assets) > 60:
                self.out(f"    … dan {len(assets) - 60} aset lainnya")
        self.pause()

    def _history_search_findings(self) -> None:
        keyword = self.ask_default("Kata kunci (nama / module / target / evidence)", "").strip()
        severity = self.ask_default("Filter severity (opsional: low/medium/high/critical)", "").strip().lower()
        if not keyword and not severity:
            self.out("  ! Isi kata kunci atau severity.", dim=True)
            self.pause()
            return
        sql = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []
        if keyword:
            like = f"%{keyword}%"
            sql += " AND (name LIKE ? OR module LIKE ? OR target LIKE ? OR evidence LIKE ?)"
            params += [like, like, like, like]
        if severity:
            sql += " AND lower(severity) = ?"
            params.append(severity)
        sql += " ORDER BY id DESC LIMIT 100"
        rows = db.query(sql, tuple(params))
        self.section("HASIL PENCARIAN TEMUAN")
        if not rows:
            self.out("  Tidak ada temuan yang cocok.")
        else:
            for f in rows:
                self.out(
                    f"  scan#{f.get('scan_id')} [{str(f.get('severity') or 'info').upper():<8}] "
                    f"{f.get('name') or '-'} · {f.get('module') or '-'} · {f.get('target') or '-'}"
                )
        self.pause()

    def _history_code_scans(self) -> None:
        self.section("RIWAYAT CODE SCAN")
        rows = db.query("SELECT * FROM code_scans ORDER BY id DESC LIMIT 30")
        if not rows:
            self.out("  Belum ada code scan.")
        else:
            for r in rows:
                self.out(
                    f"  #{r.get('id'):<4} {str(r.get('created_at') or ''):<22} "
                    f"temuan={r.get('findings_count', 0):<4} lang={r.get('language') or '-':<14} "
                    f"{r.get('target') or '-'}"
                )
        self.pause()

    # ------------------------------------------------------------------
    # 6. Reports & diff
    # ------------------------------------------------------------------
    def _menu_report(self) -> None:
        self._submenu(
            "LAPORAN & DIFF",
            [
                ("1", "Buat laporan scan (HTML / JSON / Markdown)", self._report_make),
                ("2", "Diff dua scan", self._diff_make),
            ],
        )

    def _report_make(self) -> None:
        sid = self.ask_int("ID scan")
        if sid is None:
            return
        fmt = self.ask_default("Format (html/json/md)", "html").strip().lower()
        if fmt == "markdown":
            fmt = "md"
        argv = ["report", str(sid), "--format", fmt]
        if not self.ask_yes_no("Sertakan aset?", default=True):
            argv.append("--no-assets")
        if not self.ask_yes_no("Sertakan diff?", default=True):
            argv.append("--no-diff")
        _run_cli(argv)
        self.pause()

    def _diff_make(self) -> None:
        eng = self.ask_default("Engagement (opsional)", "").strip()
        from_s = self.ask_default("Dari scan ID (opsional; kosong = dua scan terakhir)", "").strip()
        to_s = self.ask_default("Ke scan ID (opsional)", "").strip()
        fmt = self.ask_default("Format laporan diff (none/html/json/md)", "none").strip().lower()
        argv = ["diff"]
        if eng:
            argv += ["--engagement", eng]
        if from_s:
            argv += ["--from", from_s]
        if to_s:
            argv += ["--to", to_s]
        if fmt and fmt != "none":
            argv += ["--format", fmt]
        _run_cli(argv)
        self.pause()

    # ------------------------------------------------------------------
    # 7. Templates
    # ------------------------------------------------------------------
    def _menu_templates(self) -> None:
        self._submenu(
            "TEMPLATE YAML",
            [
                ("1", "Daftar template", self._templates_list),
                ("2", "Validasi file template", self._templates_validate),
                ("3", "Impor template (file / ZIP / URL)", self._templates_import),
                ("4", "Aktifkan template", lambda: self._templates_toggle(True)),
                ("5", "Nonaktifkan template", lambda: self._templates_toggle(False)),
            ],
        )

    def _templates_list(self) -> None:
        tags = self.ask_default("Filter tags (pisahkan koma, opsional)", "").strip()
        sev = self.ask_default("Filter severity (opsional)", "").strip().lower()
        argv = ["templates", "list"]
        if tags:
            argv += ["--tags", tags]
        if sev:
            argv += ["--severity", sev]
        _run_cli(argv)
        self.pause()

    def _templates_validate(self) -> None:
        path = self.ask_default("Path file template YAML", "").strip()
        if not path:
            return
        _run_cli(["templates", "validate", path])
        self.pause()

    def _templates_import(self) -> None:
        src = self.ask_default("Path file / ZIP atau URL template", "").strip()
        if not src:
            return
        _run_cli(["templates", "import", src])
        self.pause()

    def _templates_toggle(self, enable: bool) -> None:
        tid = self.ask_default("Template ID", "").strip()
        if not tid:
            return
        _run_cli(["templates", "enable" if enable else "disable", tid])
        self.pause()

    # ------------------------------------------------------------------
    # 8. OOB
    # ------------------------------------------------------------------
    def _menu_oob(self) -> None:
        self._submenu(
            "OOB / CALLBACK",
            [
                ("1", "Status OOB", lambda: self._cli_and_pause(["oob", "status"])),
                ("2", "Uji callback", lambda: self._cli_and_pause(["oob", "test"])),
                ("3", "Daftar session", lambda: self._cli_and_pause(["oob", "sessions"])),
                ("4", "Daftar interaksi", lambda: self._cli_and_pause(["oob", "interactions"])),
                ("5", "Tutup session", self._oob_close),
            ],
        )

    def _oob_close(self) -> None:
        sid = self.ask_int("ID session OOB")
        if sid is None:
            return
        _run_cli(["oob", "close", str(sid)])
        self.pause()

    def _cli_and_pause(self, argv: Sequence[str]) -> None:
        _run_cli(argv)
        self.pause()

    # ------------------------------------------------------------------
    # 9. Monitoring
    # ------------------------------------------------------------------
    def _menu_monitor(self) -> None:
        self._submenu(
            "MONITORING & ALERT",
            [
                ("1", "Daftar monitor", lambda: self._cli_and_pause(["monitor", "list"])),
                ("2", "Tambah monitor", self._monitor_add),
                ("3", "Aktifkan / nonaktifkan monitor", self._monitor_toggle),
                ("4", "Hapus monitor", self._monitor_remove),
                ("5", "Jalankan monitor sekarang", self._monitor_run),
                ("6", "Jalankan semua monitor jatuh tempo (cron)", lambda: self._cli_and_pause(["monitor", "run-due"])),
                ("7", "Daftar kanal notifikasi (masked)", lambda: self._cli_and_pause(["monitor", "alerts"])),
                ("8", "Kelola kanal notifikasi (Telegram/Discord/Slack/Webhook/SMTP)", self._menu_channels),
            ],
            intro=(
                "Penjadwalan otomatis: panggil `goodseye monitor run-due` lewat cron / systemd timer / Termux job. "
                "Atur kanal notifikasi di menu [8]."
            ),
        )

    def _monitor_add(self) -> None:
        eng = self.ask_default("Engagement", "").strip()
        if not eng:
            self.out("  ! Engagement wajib diisi.", dim=True)
            self.pause()
            return
        target = self.ask_default("Target spesifik (opsional)", "").strip()
        profile = self.ask_default("Profil scan", "bugbounty-default").strip().lower()
        interval = self.ask_default("Interval (30m/6h/24h/7d/detik)", "24h").strip()
        sev = self.ask_default("Notifikasi minimal severity (info/low/medium/high/critical)", "medium").strip().lower()
        notify = self.ask_default("Kanal notifikasi, pisahkan koma (opsional)", "").strip()
        disabled = self.ask_yes_no("Buat dalam keadaan nonaktif?", default=False)
        argv = ["monitor", "add", "--engagement", eng, "--profile", profile, "--interval", interval,
                "--notify-severity", sev]
        if target:
            argv += ["--target", target]
        for ch in [x.strip() for x in notify.split(",") if x.strip()]:
            argv += ["--notify", ch]
        if disabled:
            argv.append("--disabled")
        _run_cli(argv)
        self.pause()

    def _monitor_toggle(self) -> None:
        mid = self.ask_int("ID monitor")
        if mid is None:
            return
        enable = self.ask_yes_no("Aktifkan monitor?", default=True)
        _run_cli(["monitor", "enable" if enable else "disable", str(mid)])
        self.pause()

    def _monitor_remove(self) -> None:
        mid = self.ask_int("ID monitor")
        if mid is None:
            return
        _run_cli(["monitor", "remove", str(mid)])
        self.pause()

    def _monitor_run(self) -> None:
        mid = self.ask_int("ID monitor")
        if mid is None:
            return
        _run_cli(["monitor", "run", str(mid)])
        self.pause()

    # ------------------------------------------------------------------
    # 9b. Notification channels (pengganti Settings -> Notifications web)
    # ------------------------------------------------------------------
    def _menu_channels(self) -> None:
        self._submenu(
            "KANAL NOTIFIKASI",
            [
                ("1", "Daftar kanal (masked)", self._channels_list),
                ("2", "Tambah kanal", self._channels_add),
                ("3", "Aktifkan / nonaktifkan kanal", self._channels_toggle),
                ("4", "Hapus kanal", self._channels_delete),
                ("5", "Tes kirim notifikasi", self._channels_test),
            ],
            intro="Secret kanal (token/password/URL webhook) disimpan terenkripsi dan ditampilkan ter-mask.",
        )

    def _channels_list(self) -> None:
        from .modules.monitor import alerts

        self.section("DAFTAR KANAL NOTIFIKASI")
        rows = alerts.list_channels(public=True)
        if not rows:
            self.out("  Belum ada kanal notifikasi. Tambahkan lewat menu [2].")
        for r in rows:
            self.out(
                f"  #{r.get('id'):<3} [{str(r.get('type') or '-'):<8}] {str(r.get('name') or '-'):<22} "
                f"{'aktif' if r.get('enabled') else 'nonaktif'}"
            )
            self.out(f"       config: {json.dumps(r.get('config') or {}, ensure_ascii=False)}", dim=True)
        self.pause()

    def _channels_add(self) -> None:
        from .modules.monitor import alerts

        self.section("TAMBAH KANAL NOTIFIKASI")
        types = list(alerts.CHANNEL_TYPES.keys())
        for idx, key in enumerate(types, 1):
            spec = alerts.CHANNEL_TYPES[key]
            fields = ", ".join(spec.get("fields") or [])
            self.out(f"    {idx}. {key:<9} {spec.get('label')}  ({fields})")
        raw = self.ask_default("Tipe kanal (nomor/nama)", "1").strip().lower()
        if raw.isdigit() and 1 <= int(raw) <= len(types):
            ctype = types[int(raw) - 1]
        elif raw in alerts.CHANNEL_TYPES:
            ctype = raw
        else:
            self.out("  ! Tipe kanal tidak dikenal.", dim=True)
            self.pause()
            return
        name = self.ask_default("Nama kanal", ctype).strip() or ctype
        cfg: dict[str, Any] = {}
        if ctype == "telegram":
            cfg["bot_token"] = self.ask_secret("Bot token Telegram: ").strip()
            cfg["chat_id"] = self.ask_default("Chat ID", "").strip()
        elif ctype in ("discord", "slack"):
            cfg["webhook_url"] = self.ask_secret("Webhook URL: ").strip()
        elif ctype == "webhook":
            cfg["url"] = self.ask_secret("URL webhook: ").strip()
            sec = self.ask_secret("Secret header opsional (kosongkan jika tidak): ").strip()
            if sec:
                cfg["secret"] = sec
        elif ctype == "smtp":
            cfg["host"] = self.ask_default("Host SMTP", "").strip()
            cfg["port"] = self.ask_default("Port SMTP", "587").strip() or "587"
            cfg["username"] = self.ask_default("Username SMTP (opsional)", "").strip()
            pw = self.ask_secret("Password SMTP (opsional): ").strip()
            if pw:
                cfg["password"] = pw
            cfg["from"] = self.ask_default("Alamat pengirim (From)", "").strip()
            cfg["to"] = self.ask_default("Alamat tujuan (pisahkan koma)", "").strip()
            cfg["tls"] = self.ask_yes_no("Gunakan STARTTLS/TLS?", default=True)
        enabled = self.ask_yes_no("Aktifkan kanal sekarang?", default=True)
        try:
            cid = alerts.save_channel(ctype, name, cfg, enabled=enabled)
            self.out(f"  ✓ Kanal #{cid} ({ctype}) disimpan.")
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! Gagal menyimpan: {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _channels_toggle(self) -> None:
        from .modules.monitor import alerts

        cid = self.ask_int("ID kanal")
        if cid is None:
            return
        if alerts.get_channel(cid, decrypt=False) is None:
            self.out(f"  ! Kanal #{cid} tidak ditemukan.", dim=True)
            self.pause()
            return
        enabled = self.ask_yes_no("Aktifkan kanal?", default=True)
        alerts.set_channel_enabled(cid, enabled)
        self.out(f"  ✓ Kanal #{cid} {'diaktifkan' if enabled else 'dinonaktifkan'}.")
        self.pause()

    def _channels_delete(self) -> None:
        from .modules.monitor import alerts

        cid = self.ask_int("ID kanal")
        if cid is None:
            return
        if not self.ask_yes_no(f"Hapus kanal #{cid}?", default=False):
            return
        ok = alerts.delete_channel(cid)
        self.out(f"  ✓ Kanal #{cid} dihapus." if ok else f"  ! Kanal #{cid} tidak ditemukan.", dim=not ok)
        self.pause()

    def _channels_test(self) -> None:
        import asyncio

        from .modules.monitor import alerts

        cid = self.ask_int("ID kanal")
        if cid is None:
            return
        self.out("  Mengirim pesan tes...", dim=True)
        try:
            result = asyncio.run(alerts.test_channel(cid))
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
            self.pause()
            return
        if result.get("ok"):
            self.out("  ✓ Pesan tes terkirim.")
        else:
            self.out(f"  ! Gagal mengirim: {result.get('error') or result}", dim=True)
        self.pause()

    # ------------------------------------------------------------------
    # 10. Auth profiles
    # ------------------------------------------------------------------
    def _menu_auth_profiles(self) -> None:
        self._submenu(
            "AUTH PROFILES (TERENKRIPSI)",
            [
                ("1", "Daftar auth profile", lambda: self._cli_and_pause(["auth-profile", "list"])),
                ("2", "Tambah auth profile", self._auth_profile_add),
                ("3", "Hapus auth profile", self._auth_profile_remove),
            ],
        )

    def _auth_profile_remove(self) -> None:
        name = self.ask_default("Nama auth profile", "").strip()
        if not name:
            return
        _run_cli(["auth-profile", "remove", name])
        self.pause()

    def _auth_profile_add(self) -> None:
        self.section("TAMBAH AUTH PROFILE")
        self.out("  Tipe: [1] Bearer  [2] API key  [3] Basic  [4] Cookie  [5] Header  [6] Form login  [7] OAuth2 client")
        ptype = self.ask_default("Pilih tipe (1-7)", "1").strip()
        name = self.ask_default("Nama profile", "").strip()
        if not name:
            self.out("  ! Nama wajib diisi.", dim=True)
            self.pause()
            return
        argv: list[str] = ["auth-profile", "add", name]
        if ptype in ("1", "bearer"):
            token = self.ask_secret("Token Bearer: ").strip()
            if not token:
                self.out("  ! Token kosong.", dim=True)
                self.pause()
                return
            argv += ["--bearer", token]
        elif ptype in ("2", "api_key", "api-key"):
            value = self.ask_secret("Nilai API key: ").strip()
            header = self.ask_default("Nama header", "X-API-Key").strip()
            if not value:
                self.out("  ! API key kosong.", dim=True)
                self.pause()
                return
            argv += ["--api-key", value, "--header-name", header or "X-API-Key"]
        elif ptype in ("3", "basic"):
            user = self.ask_default("Username", "").strip()
            pw = self.ask_secret("Password: ")
            argv += ["--basic", f"{user}:{pw}"]
        elif ptype in ("4", "cookie"):
            raw = self.ask_secret("Cookie mentah (mis. session=abc; lain=def): ").strip()
            argv += ["--cookie", raw]
        elif ptype in ("5", "header"):
            hname = self.ask_default("Nama header", "").strip()
            hval = self.ask_secret("Nilai header: ").strip()
            argv += ["--header", f"{hname}: {hval}"]
        elif ptype in ("6", "form"):
            login_url = self.ask_default("URL login form", "").strip()
            user = self.ask_default("Username", "").strip()
            pw = self.ask_secret("Password: ")
            user_field = self.ask_default("Field username", "username").strip()
            pass_field = self.ask_default("Field password", "password").strip()
            argv += ["--form-login", login_url, "--username", user, "--password", pw,
                     "--user-field", user_field or "username", "--pass-field", pass_field or "password"]
        elif ptype in ("7", "oauth2", "oauth2_client"):
            token_url = self.ask_default("Token URL", "").strip()
            client_id = self.ask_default("Client ID", "").strip()
            secret = self.ask_secret("Client secret: ").strip()
            argv += ["--oauth2-token-url", token_url, "--client-id", client_id, "--client-secret", secret]
        else:
            self.out("  ! Tipe tidak dikenal.", dim=True)
            self.pause()
            return
        self.blank()
        _run_cli(argv)
        self.pause()

    # ------------------------------------------------------------------
    # 11. OSINT & Intel
    # ------------------------------------------------------------------
    def _menu_osint(self) -> None:
        self._submenu(
            "OSINT & INTEL",
            [
                ("1", "Email discovery / breach", self._osint_email),
                ("2", "GitHub secret scanning", self._osint_github),
                ("3", "Cloud bucket enumeration (read-only)", self._osint_buckets),
                ("4", "Intel alamat IP", self._osint_ip),
                ("5", "Intel username", self._osint_username),
                ("6", "Intel nomor telepon", self._osint_phone),
                ("7", "NIK analyzer (offline)", self._nik_scan),
            ],
            intro="Beberapa sumber publik membutuhkan internet; API key dapat diatur di menu Pengaturan.",
        )

    def _osint_email(self) -> None:
        domain = self.ask_default("Domain (opsional)", "").strip()
        url = self.ask_default("URL target (opsional)", "").strip()
        if not domain and not url:
            self.out("  ! Isi domain atau URL.", dim=True)
            self.pause()
            return
        names = self.ask_default("Nama kandidat, pisahkan koma (opsional)", "").strip()
        argv = ["osint", "email"]
        if domain:
            argv += ["--domain", domain]
        if url:
            argv += ["--url", url]
        if names:
            argv += ["--names", names]
        if self.ask_yes_no("Cek breach (butuh API key HIBP)?", default=False):
            argv.append("--breach")
        if self.ask_yes_no("Cek Gravatar?", default=False):
            argv.append("--gravatar")
        _run_cli(argv)
        self.pause()

    def _osint_github(self) -> None:
        org = self.ask_default("Organisasi GitHub (opsional)", "").strip()
        repo = self.ask_default("Repo owner/name (opsional)", "").strip()
        query = self.ask_default("Kata kunci pencarian repo (opsional)", "").strip()
        if not (org or repo or query):
            self.out("  ! Isi minimal salah satu: org, repo, atau query.", dim=True)
            self.pause()
            return
        token = self.ask_secret("GitHub token (opsional; kosong = env/settings): ").strip()
        argv = ["osint", "github"]
        if org:
            argv += ["--org", org]
        if repo:
            argv += ["--repo", repo]
        if query:
            argv += ["--query", query]
        if token:
            argv += ["--token", token]
        _run_cli(argv)
        self.pause()

    def _osint_buckets(self) -> None:
        names = self.ask_default("Nama/kata kunci bucket, pisahkan koma", "").strip()
        if not names:
            self.out("  ! Minimal satu nama bucket.", dim=True)
            self.pause()
            return
        providers = self.ask_default("Provider (aws,gcs,azure,digitalocean,backblaze,r2; kosong = semua)", "").strip()
        argv = ["osint", "buckets"]
        for n in [x.strip() for x in names.split(",") if x.strip()]:
            argv += ["--name", n]
        if providers:
            argv += ["--providers", providers]
        if self.ask_yes_no("Uji izin tulis non-destruktif? (opt-in)", default=False):
            argv.append("--allow-write")
        _run_cli(argv)
        self.pause()

    def _osint_ip(self) -> None:
        ip = self.ask_default("Alamat IP", "").strip()
        if not ip:
            return
        argv = ["osint", "intel", "ip", ip]
        if self.ask_yes_no("Mode deep?", default=False):
            argv.append("--deep")
        _run_cli(argv)
        self.pause()

    def _osint_username(self) -> None:
        user = self.ask_default("Username", "").strip()
        if not user:
            return
        _run_cli(["osint", "intel", "username", user])
        self.pause()

    def _osint_phone(self) -> None:
        phone = self.ask_default("Nomor telepon (mis. +62812xxxx)", "").strip()
        if not phone:
            return
        _run_cli(["osint", "intel", "phone", phone])
        self.pause()

    # ------------------------------------------------------------------
    # 12. Utilities
    # ------------------------------------------------------------------
    def _menu_utils(self) -> None:
        self._submenu(
            "UTILITAS OPERATOR (OFFLINE)",
            [
                ("1", "Encode / decode (Base64, URL, hex, HTML, ROT13, binary)", self._utils_codec),
                ("2", "JWT inspect (decode tanpa verifikasi)", self._utils_jwt),
                ("3", "Hash (semua algoritma)", self._utils_hash),
                ("4", "Identifikasi jenis hash", self._utils_identify_hash),
                ("5", "HMAC", self._utils_hmac),
                ("6", "Payload cheatsheet", self._utils_payloads),
                ("7", "Dork query generator", self._utils_dorks),
            ],
        )

    def _utils_codec(self) -> None:
        from .modules.utils import encoders

        self.section("ENCODE / DECODE")
        self.out("  Skema: " + ", ".join(encoders.SCHEMES.keys()))
        self.out("  Mode: [1] encode  [2] decode  [3] encode-all  [4] decode-all")
        mode = self.ask_default("Pilih mode", "1").strip()
        data = self.ask_default("Data", "").strip()
        if not data:
            self.out("  ! Data kosong.", dim=True)
            self.pause()
            return
        try:
            if mode == "1":
                scheme = self.ask_default("Skema", "base64").strip().lower()
                self.out(encoders.encode(data, scheme))
            elif mode == "2":
                scheme = self.ask_default("Skema", "base64").strip().lower()
                self.out(encoders.decode(data, scheme))
            elif mode == "3":
                self.dump_json(encoders.encode_all(data))
            elif mode == "4":
                self.dump_json(encoders.decode_all(data))
            else:
                self.out("  ! Mode tidak dikenal.", dim=True)
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _utils_jwt(self) -> None:
        from .modules.utils import encoders

        token = self.ask_default("Token JWT", "").strip()
        if not token:
            return
        try:
            self.dump_json(encoders.jwt_inspect(token))
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _utils_hash(self) -> None:
        from .modules.utils import hash_tools

        text = self.ask_default("Teks yang di-hash", "")
        if text == "":
            return
        try:
            self.dump_json(hash_tools.compute_all(text))
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _utils_identify_hash(self) -> None:
        from .modules.utils import hash_tools

        value = self.ask_default("Nilai hash", "").strip()
        if not value:
            return
        self.dump_json(hash_tools.identify_hash(value))
        self.pause()

    def _utils_hmac(self) -> None:
        from .modules.utils import hash_tools

        text = self.ask_default("Teks / pesan", "")
        key = self.ask_secret("Kunci HMAC: ")
        algo = self.ask_default("Algoritma (md5/sha1/sha256/sha384/sha512)", "sha256").strip().lower()
        try:
            self.out(hash_tools.compute_hmac(text, key, algo))
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _utils_payloads(self) -> None:
        from .modules.utils import payloads

        cats = payloads.list_categories()
        self.out("  Kategori:")
        for idx, c in enumerate(cats, 1):
            self.out(f"    {idx:>2}. {c['id']:<18} {c['label']} ({c['count']})")
        raw = self.ask_default("Kategori (nama / nomor; kosong = semua)", "").strip()
        category: str | None = None
        if raw:
            if raw.isdigit() and 1 <= int(raw) <= len(cats):
                category = cats[int(raw) - 1]["id"]
            else:
                category = raw.lower()
        query = self.ask_default("Filter kata kunci (opsional)", "").strip()
        try:
            self.dump_json(payloads.payload_cheatsheet(category, query=query))
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
        self.pause()

    def _utils_dorks(self) -> None:
        from .modules.osint import intel

        target = self.ask_default("Target (domain / email / organisasi / username)", "").strip()
        if not target:
            return
        ttype = self.ask_default("Tipe (domain/email/org/username)", "domain").strip().lower()
        limit = self.ask_int("Batas jumlah dork", 20) or 20
        try:
            items = intel.dork_queries(target, target_type=ttype, limit=limit)
        except Exception as exc:  # noqa: BLE001
            self.out(f"  ! {type(exc).__name__}: {exc}", dim=True)
            self.pause()
            return
        self.section("DORK QUERIES")
        for i, it in enumerate(items, 1):
            self.out(f"  {i:>2}. {it.get('query')}")
            self.out(f"      {it.get('url')}")
        self.pause()

    # ------------------------------------------------------------------
    # 13. Settings
    # ------------------------------------------------------------------
    def _menu_settings(self) -> None:
        self._submenu(
            "PENGATURAN",
            [
                ("1", "Tampilkan konfigurasi", self._settings_show),
                ("2", "Ubah default scan", self._settings_scan),
                ("3", "Konfigurasi OOB (Interactsh / Webhook)", self._settings_oob),
                ("4", "Integrasi API key (terenkripsi)", self._settings_integrations),
            ],
        )

    def _settings_show(self) -> None:
        from .core import settings as settings_mod

        self.section("KONFIGURASI")
        cfg = config.load_config()
        self.out("  Scan defaults:")
        self.dump_json(cfg.get("scan") or {})
        self.out("\n  OOB:")
        self.dump_json(settings_mod.get_oob_config())
        self.out("\n  Integrasi:")
        for key, info in settings_mod.public_integrations().items():
            status = f"terisi ({info.get('masked')})" if info.get("configured") else "kosong"
            self.out(f"    {info.get('label')} [{key}]: {status}")
        self.out(f"\n  Data dir: {config.data_dir()}")
        self.pause()

    def _settings_scan(self) -> None:
        self.section("UBAH DEFAULT SCAN")
        cfg = config.load_config()
        scan = cfg.setdefault("scan", {})
        fields: list[tuple[str, type]] = [
            ("concurrency", int),
            ("delay", float),
            ("jitter", float),
            ("timeout", float),
            ("retries", int),
            ("max_requests", int),
            ("max_pages", int),
            ("max_depth", int),
            ("port_timeout", float),
            ("port_concurrency", int),
            ("proxy", str),
            ("user_agent", str),
            ("verify_tls", bool),
        ]
        for idx, (key, _) in enumerate(fields, 1):
            self.out(f"    {idx:>2}. {key:<18} = {scan.get(key)!r}")
        raw = self.ask_default("Pilih nomor field (kosong = batal)", "").strip()
        if not raw:
            return
        if not raw.isdigit() or not (1 <= int(raw) <= len(fields)):
            self.out("  ! Pilihan tidak valid.", dim=True)
            self.pause()
            return
        key, typ = fields[int(raw) - 1]
        cur = scan.get(key)
        if typ is bool:
            new_val: Any = self.ask_yes_no(f"{key} aktif?", default=bool(cur))
        elif typ is str:
            self.out("  (ketik '-' untuk mengosongkan)", dim=True)
            val = self.ask_default(f"{key} (sekarang: {cur})", str(cur or "")).strip()
            if val == "-":
                val = ""
            new_val = val
        else:
            val = self.ask_default(f"{key} (sekarang: {cur})", str(cur if cur is not None else "")).strip()
            if not val:
                return
            try:
                new_val = typ(val)
            except ValueError:
                self.out("  ! Nilai tidak valid.", dim=True)
                self.pause()
                return
        scan[key] = new_val
        config.save_config(cfg)
        self.out(f"  ✓ {key} disimpan = {new_val!r}")
        self.pause()

    def _settings_oob(self) -> None:
        from .core import settings as settings_mod

        self.section("KONFIGURASI OOB")
        cur = settings_mod.get_oob_config()
        self.out("  Provider: [1] interactsh_public  [2] interactsh_self  [3] webhook")
        self.out(f"  Sekarang: {cur.get('provider')} · server={cur.get('server') or '-'} · callback={cur.get('callback_base_url') or '-'}")
        raw = self.ask_default("Pilih provider (nomor/nama; kosong = tetap)", str(cur.get("provider") or "interactsh_public")).strip().lower()
        mapping = {"1": "interactsh_public", "2": "interactsh_self", "3": "webhook", "interactsh_public": "interactsh_public",
                   "interactsh_self": "interactsh_self", "webhook": "webhook"}
        provider = mapping.get(raw)
        if not provider:
            self.out("  ! Provider tidak dikenal.", dim=True)
            self.pause()
            return
        patch: dict[str, Any] = {"provider": provider}
        patch["server"] = self.ask_default("Server Interactsh", str(cur.get("server") or "oast.pro")).strip() or "oast.pro"
        patch["self_hosted_url"] = self.ask_default("Self-hosted URL (khusus interactsh_self; kosongkan jika tidak)", str(cur.get("self_hosted_url") or "")).strip()
        patch["callback_base_url"] = self.ask_default("Callback base URL (khusus webhook, mis. https://callback.domain-anda/cb)", str(cur.get("callback_base_url") or "")).strip()
        ttl_raw = self.ask_default("TTL session OOB (jam)", str(cur.get("session_ttl_hours") or 24)).strip()
        try:
            patch["session_ttl_hours"] = int(ttl_raw) if ttl_raw else int(cur.get("session_ttl_hours") or 24)
        except ValueError:
            patch["session_ttl_hours"] = int(cur.get("session_ttl_hours") or 24)
        if provider == "webhook" and not patch["callback_base_url"]:
            self.out("  ! Provider webhook memerlukan callback_base_url.", dim=True)
            self.pause()
            return
        if provider == "interactsh_self" and not patch["self_hosted_url"]:
            self.out("  ! Provider interactsh_self memerlukan self_hosted_url.", dim=True)
            self.pause()
            return
        settings_mod.set_oob_config(patch)
        self.out("  ✓ Konfigurasi OOB disimpan.")
        self.dump_json(settings_mod.get_oob_config())
        self.pause()

    def _settings_integrations(self) -> None:
        from .core import settings as settings_mod

        self.section("INTEGRASI API KEY")
        items = settings_mod.public_integrations()
        keys = list(items.keys())
        for idx, key in enumerate(keys, 1):
            info = items[key]
            status = f"terisi {info.get('masked')}" if info.get("configured") else "kosong"
            self.out(f"    {idx:>2}. {key:<20} {info.get('label'):<28} {status}")
        raw = self.ask_default("Pilih nomor / nama key (kosong = batal)", "").strip()
        if not raw:
            return
        if raw.isdigit() and 1 <= int(raw) <= len(keys):
            key = keys[int(raw) - 1]
        elif raw in items:
            key = raw
        else:
            self.out("  ! Key tidak dikenal.", dim=True)
            self.pause()
            return
        val = self.ask_secret(f"Nilai untuk {key} (kosongkan untuk menghapus): ").strip()
        settings_mod.set_integrations({key: val})
        self.out(f"  ✓ {key} diperbarui (disimpan terenkripsi).")
        self.pause()

    # ------------------------------------------------------------------
    # 15. Account / init
    # ------------------------------------------------------------------
    def _menu_account(self) -> None:
        self._submenu(
            "AKUN & INISIALISASI",
            [
                ("1", "Status akun & data", self._account_status),
                ("2", "Inisialisasi user admin (init)", self._account_init),
                ("3", "Reset password / nonaktifkan 2FA", self._account_reset),
            ],
            intro="CLI lokal tidak mewajibkan login; init berguna untuk database admin/2FA/kompatibilitas.",
        )

    def _account_status(self) -> None:
        self.section("STATUS AKUN")
        users = db.query("SELECT id, username, totp_enabled, created_at, last_login FROM users ORDER BY id")
        if not users:
            self.out("  Belum ada user admin. Jalankan Inisialisasi (init) bila diperlukan.")
        else:
            for u in users:
                self.out(
                    f"  #{u.get('id')} {u.get('username')} · 2FA={'aktif' if u.get('totp_enabled') else 'nonaktif'} "
                    f"· dibuat {u.get('created_at')}"
                )
        self.out(f"  Data dir : {config.data_dir()}")
        self.out(f"  Database : {config.db_path()}")
        try:
            mode = oct(config.db_path().stat().st_mode & 0o777)
            self.out(f"  Mode DB  : {mode}")
        except OSError:
            pass
        self.pause()

    def _account_init(self) -> None:
        _run_cli(["init"])
        self.pause()

    def _account_reset(self) -> None:
        username = self.ask_default("Username (kosong = user pertama)", "").strip()
        disable_2fa = self.ask_yes_no("Nonaktifkan 2FA juga?", default=False)
        argv = ["reset-password"]
        if username:
            argv += ["--username", username]
        if disable_2fa:
            argv.append("--disable-2fa")
        _run_cli(argv)
        self.pause()


def run_shell() -> int:
    from .cli import _setup_stdio

    _setup_stdio()
    try:
        return GoodsEyeShell().run()
    except KeyboardInterrupt:
        print("\n  Dibatalkan.")
        return 130
    except EOFError:
        print("\n  Sampai jumpa. Goods Eye · Developed by Geng")
        return 0
