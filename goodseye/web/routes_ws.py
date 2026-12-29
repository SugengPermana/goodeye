"""WebSocket Goods Eye: terminal web (Safe Console / Full Shell POSIX) + streaming job.

Keamanan:
- Origin validation (cegah Cross-Site WebSocket Hijacking) + cookie session HttpOnly.
- Safe Console hanya menjalankan ``python -m goodseye ...`` (subcommand `web` diblokir).
- Full Shell hanya tersedia di POSIX (Linux/Termux) dan harus diaktifkan dengan password.
- Terminal diputus saat logout / session di-revoke (registry ``_terminals``).
"""
from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import shlex
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from .. import auth, config
from ..core.jobs import manager
from ..core.logger import get_logger
from .routes_auth import SESSION_COOKIE

log = get_logger("web.ws")

router = APIRouter()

POSIX_SHELL_AVAILABLE = os.name == "posix"
SAFE_PROMPT = "goodseye> "
SAFE_BLOCKED_SUBCOMMANDS = {"web"}
_ANSI_RE = re.compile(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\)|[@-_])")
_SAFE_PROG_NAMES = {"goodseye", "goodseye.exe"}


# ---------------------------------------------------------------------------
# Auth & origin
# ---------------------------------------------------------------------------
def _truthy_env(name: str) -> bool:
    return str(os.environ.get(name, "")).strip().lower() in ("1", "true", "yes", "on")


def _allowed_origins() -> set[str]:
    raw = os.environ.get("GOODSEYE_ALLOWED_ORIGINS", "")
    out: set[str] = set()
    for item in raw.split(","):
        item = item.strip().lower().rstrip("/")
        if item:
            out.add(item)
    return out


def _origin_ok(websocket: WebSocket) -> bool:
    origin = (websocket.headers.get("origin") or "").strip()
    if not origin:
        # Klien non-browser (tes/CLI) tidak mengirim Origin; tetap wajib session.
        return True
    if origin.lower().rstrip("/") in _allowed_origins():
        return True
    host = (websocket.headers.get("host") or "").strip()
    if _truthy_env("GOODSEYE_TRUST_PROXY"):
        host = (websocket.headers.get("x-forwarded-host") or host).split(",")[0].strip() or host
    try:
        parsed = urlparse(origin)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return bool(host) and parsed.netloc.lower() == host.lower()


def _session_from_websocket(websocket: WebSocket) -> dict | None:
    token = websocket.cookies.get(SESSION_COOKIE)
    if not token:
        return None
    try:
        return auth.lookup_session(token)
    except Exception:  # noqa: BLE001
        return None


async def _ws_send_json(websocket: WebSocket, payload: dict[str, Any]) -> bool:
    try:
        await websocket.send_text(json.dumps(payload, ensure_ascii=False, default=str))
        return True
    except Exception:  # noqa: BLE001 — koneksi ditutup
        return False


async def _cancel_tasks(tasks: list[asyncio.Task]) -> None:
    for task in tasks:
        if not task.done():
            task.cancel()
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


# ---------------------------------------------------------------------------
# Registry terminal per session (diputus saat logout / revoke)
# ---------------------------------------------------------------------------
class TerminalConnection:
    """Satu koneksi WebSocket terminal; menyimpan handle backend untuk force-close."""

    def __init__(self, websocket: WebSocket, session: dict):
        self.websocket = websocket
        self.session = session
        self.session_id = int(session["id"])
        self.user_id = int(session["user_id"])
        self.closed = False
        self.backend: Any = None

    async def force_close(self, code: int = 4001, reason: str = "Sesi diakhiri") -> None:
        self.closed = True
        try:
            await self.websocket.close(code=code, reason=reason)
        except Exception:  # noqa: BLE001
            pass
        backend = self.backend
        if backend is not None:
            with contextlib.suppress(Exception):
                await backend.aclose()


_terminals: dict[int, set[TerminalConnection]] = {}


def register_terminal(conn: TerminalConnection) -> None:
    _terminals.setdefault(conn.session_id, set()).add(conn)


def unregister_terminal(conn: TerminalConnection) -> None:
    bucket = _terminals.get(conn.session_id)
    if bucket:
        bucket.discard(conn)
        if not bucket:
            _terminals.pop(conn.session_id, None)


def active_terminal_count() -> int:
    return sum(len(v) for v in _terminals.values())


async def close_terminals_for_session(session_id: int, code: int = 4001) -> int:
    conns = list(_terminals.get(int(session_id), ()))
    for conn in conns:
        await conn.force_close(code, "Sesi berakhir")
    return len(conns)


async def close_terminals_except(session_id: int, code: int = 4001) -> int:
    targets = [
        conn
        for sid, conns in list(_terminals.items())
        if int(sid) != int(session_id)
        for conn in list(conns)
    ]
    for conn in targets:
        await conn.force_close(code, "Sesi diakhiri")
    return len(targets)


async def close_all_terminals(code: int = 1001) -> int:
    conns = [c for conns in list(_terminals.values()) for c in list(conns)]
    for conn in conns:
        await conn.force_close(code, "Server berhenti")
    return len(conns)


# ---------------------------------------------------------------------------
# Safe Console — emulasi terminal baris untuk subcommand `goodseye`
# ---------------------------------------------------------------------------
def _normalize_output(text: str, *, strip_ansi: bool = True) -> str:
    if not text:
        return ""
    if strip_ansi:
        text = _ANSI_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.replace("\n", "\r\n")


def _safe_env(cols: int, rows: int) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    env["TERM"] = "xterm-256color"
    env["COLUMNS"] = str(int(cols))
    env["LINES"] = str(int(rows))
    env["GOODSEYE_HOME"] = str(config.data_dir())
    # jangan pernah mewariskan password ke subprocess
    env.pop("GOODSEYE_PASSWORD", None)
    return env


class SafeConsole:
    """Console aman: hanya menjalankan ``goodseye`` (tanpa shell bebas).

    Input karakter diproses manual: echo, backspace, Ctrl+C (mematikan child),
    Ctrl+L (bersihkan layar), enter untuk eksekusi. Output child dinormalisasi
    ke ``\\r\\n`` agar tampil rapi di xterm.js.
    """

    mode = "safe"

    def __init__(self, conn: TerminalConnection, websocket: WebSocket):
        self.conn = conn
        self.websocket = websocket
        self.buffer = ""
        self.history: list[str] = []
        self.proc: subprocess.Popen | None = None
        self.task: asyncio.Task | None = None
        self.cols = 100
        self.rows = 30
        self.cwd = Path.home()
        self._esc_state = ""

    # ---- output ----
    async def _send_output(self, text: str) -> None:
        if self.conn.closed or not text:
            return
        await _ws_send_json(self.websocket, {"type": "output", "data": text})

    async def _out_raw(self, text: str) -> None:
        await self._send_output(text)

    async def _out_normalized(self, text: str) -> None:
        if text:
            await self._send_output(_normalize_output(text))

    async def _prompt(self) -> None:
        await self._out_raw(SAFE_PROMPT)

    # ---- lifecycle ----
    async def start(self) -> None:
        await self._out_raw(
            "Goods Eye Safe Console — hanya perintah `goodseye` yang diizinkan.\r\n"
            "Ketik `goodseye --help` untuk daftar perintah. Ctrl+C menghentikan proses berjalan.\r\n"
        )
        await self._prompt()

    async def aclose(self) -> None:
        task = self.task
        if task is not None and not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self._kill_child()

    def resize(self, cols: int, rows: int) -> None:
        self.cols = cols
        self.rows = rows

    def _kill_child(self) -> None:
        proc = self.proc
        if proc is None:
            return
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.terminate()
            try:
                proc.wait(timeout=1.0)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    proc.kill()

    async def _interrupt(self) -> None:
        proc = self.proc
        if proc is None or proc.poll() is not None:
            return
        with contextlib.suppress(Exception):
            proc.terminate()
        await asyncio.sleep(0.15)
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
        await self._out_raw("^C\r\n")

    # ---- input ----
    async def feed(self, data: str) -> None:
        if not data:
            return
        data = data.replace("\r\n", "\r").replace("\n", "\r")
        for ch in data:
            if self.conn.closed:
                return
            # buang sequence escape (panah, function key, dsb.)
            if self._esc_state:
                if self._esc_state == "esc":
                    self._esc_state = "csi" if ch in "[O" else ""
                elif self._esc_state == "csi" and 0x40 <= ord(ch) <= 0x7E:
                    self._esc_state = ""
                continue
            if ch == "\x1b":
                self._esc_state = "esc"
                continue

            running = self.task is not None and not self.task.done()
            if running:
                if ch == "\x03":
                    await self._interrupt()
                continue

            if ch == "\r":
                line = self.buffer
                self.buffer = ""
                await self._out_raw("\r\n")
                if line.strip():
                    self.history.append(line)
                    if len(self.history) > 200:
                        del self.history[: len(self.history) - 200]
                    self.task = asyncio.create_task(self._execute(line.strip()))
                else:
                    await self._prompt()
            elif ch in ("\x7f", "\b"):
                if self.buffer:
                    self.buffer = self.buffer[:-1]
                    await self._out_raw("\b \b")
            elif ch == "\x03":
                self.buffer = ""
                await self._out_raw("^C\r\n")
                await self._prompt()
            elif ch == "\x0c":
                await self._out_raw("\x1b[2J\x1b[H" + SAFE_PROMPT + self.buffer)
            elif ch == "\t":
                continue
            elif ord(ch) >= 32:
                self.buffer += ch
                await self._out_raw(ch)

    # ---- eksekusi ----
    def _validate_command(self, cmdline: str) -> tuple[list[str] | None, str]:
        try:
            args = shlex.split(cmdline, posix=True)
        except ValueError as exc:
            return None, f"Argumen tidak valid: {exc}"
        if not args:
            return None, ""
        prog = args[0].strip()
        if prog.lower() not in _SAFE_PROG_NAMES:
            return None, "Safe Console hanya menjalankan perintah `goodseye`. Contoh: goodseye --help"
        sub = args[1].strip().lower() if len(args) > 1 and not args[1].startswith("-") else ""
        if sub in SAFE_BLOCKED_SUBCOMMANDS:
            return None, "Perintah `web` tidak dapat dijalankan dari Safe Console karena server sedang berjalan."
        return args[1:], ""

    async def _execute(self, cmdline: str) -> None:
        try:
            argv, error = self._validate_command(cmdline)
            if argv is None:
                if error:
                    await self._out_normalized(error + "\n")
                await self._prompt()
                return

            loop = asyncio.get_running_loop()
            queue: asyncio.Queue = asyncio.Queue()
            env = _safe_env(self.cols, self.rows)
            cwd = str(self.cwd)

            def _put(kind: str, payload: Any) -> None:
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(queue.put_nowait, (kind, payload))

            def _worker() -> None:
                try:
                    proc = subprocess.Popen(
                        [sys.executable, "-m", "goodseye", *argv],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        cwd=cwd,
                        env=env,
                    )
                except Exception as exc:  # noqa: BLE001
                    _put("error", f"Gagal menjalankan perintah: {exc}")
                    _put("exit", 1)
                    return
                self.proc = proc
                try:
                    assert proc.stdout is not None
                    fd = proc.stdout.fileno()
                    while True:
                        try:
                            chunk = os.read(fd, 4096)
                        except OSError:
                            break
                        if not chunk:
                            break
                        _put("out", chunk.decode("utf-8", errors="replace"))
                finally:
                    with contextlib.suppress(Exception):
                        if proc.stdout is not None:
                            proc.stdout.close()
                    code = proc.wait()
                    self.proc = None
                    _put("exit", int(code))

            threading.Thread(target=_worker, name="ge-safe-console", daemon=True).start()

            exit_code: int | None = None
            while True:
                kind, payload = await queue.get()
                if kind == "out":
                    await self._out_normalized(str(payload))
                elif kind == "error":
                    await self._out_normalized(str(payload) + "\n")
                elif kind == "exit":
                    exit_code = int(payload)
                    break
            # kirim exit lalu prompt
            if not self.conn.closed:
                await _ws_send_json(
                    self.websocket,
                    {"type": "exit", "code": exit_code if exit_code is not None else 0},
                )
                if exit_code not in (0, None):
                    await self._out_normalized(f"[selesai dengan kode {exit_code}]\n")
                await self._prompt()
        except asyncio.CancelledError:
            self._kill_child()
            raise
        except Exception as exc:  # noqa: BLE001
            log.warning("safe console error: %s", exc)
            with contextlib.suppress(Exception):
                await self._out_normalized(f"Kesalahan console: {exc}\n")
                await self._prompt()


# ---------------------------------------------------------------------------
# Full Shell (POSIX pty)
# ---------------------------------------------------------------------------
class PosixShell:
    """Shell penuh lewat pty; hanya tersedia di POSIX (Linux/Termux)."""

    mode = "full"

    def __init__(self, conn: TerminalConnection, websocket: WebSocket):
        self.conn = conn
        self.websocket = websocket
        self.proc: asyncio.subprocess.Process | None = None
        self.master_fd: int | None = None
        self.queue: asyncio.Queue = asyncio.Queue()
        self.loop: asyncio.AbstractEventLoop | None = None
        self._drain_task: asyncio.Task | None = None
        self._closed_event = asyncio.Event()
        self.returncode: int | None = None
        self.cols = 100
        self.rows = 30
        self._write_buffer = ""

    def _pick_shell(self) -> str:
        candidates: list[str] = []
        prefix = os.environ.get("PREFIX", "")
        if prefix:
            candidates.extend([f"{prefix}/bin/bash", f"{prefix}/bin/zsh", f"{prefix}/bin/sh"])
        env_shell = os.environ.get("SHELL", "")
        if env_shell:
            candidates.append(env_shell)
        candidates.extend(["/bin/bash", "/usr/bin/bash", "/bin/sh"])
        for cand in candidates:
            if cand and Path(cand).exists():
                return cand
        return "/bin/sh"

    async def start(self, cols: int = 100, rows: int = 30) -> None:
        if os.name != "posix":  # pragma: no cover - dijaga pemanggil
            raise RuntimeError("Full Shell hanya tersedia di POSIX")
        import fcntl
        import pty
        import struct
        import termios

        self.cols, self.rows = cols, rows
        self.loop = asyncio.get_running_loop()
        master, slave = pty.openpty()
        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["COLORTERM"] = "truecolor"
        env.setdefault("LANG", "C.UTF-8")
        env["GOODSEYE_HOME"] = str(config.data_dir())
        shell = self._pick_shell()

        def _preexec() -> None:
            with contextlib.suppress(Exception):
                os.setsid()
            with contextlib.suppress(Exception):
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        try:
            self.proc = await asyncio.create_subprocess_exec(
                shell,
                stdin=slave,
                stdout=slave,
                stderr=slave,
                preexec_fn=_preexec,
                env=env,
                cwd=str(Path.home()),
            )
        except Exception:
            os.close(master)
            os.close(slave)
            raise
        os.close(slave)
        self.master_fd = master
        os.set_blocking(master, False)
        self.resize(cols, rows)
        self.loop.add_reader(master, self._on_readable)
        self._drain_task = asyncio.create_task(self._drain_loop())

    def resize(self, cols: int, rows: int) -> None:
        self.cols, self.rows = cols, rows
        fd = self.master_fd
        if fd is None or os.name != "posix":
            return
        import fcntl
        import struct
        import termios

        with contextlib.suppress(Exception):
            fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", int(rows), int(cols), 0, 0))

    def _on_readable(self) -> None:
        fd = self.master_fd
        if fd is None:
            return
        try:
            data = os.read(fd, 65536)
        except (BlockingIOError, InterruptedError):
            return
        except OSError:
            data = b""
        if not data:
            if self.loop is not None:
                with contextlib.suppress(Exception):
                    self.loop.remove_reader(fd)
            self.queue.put_nowait(None)
            return
        self.queue.put_nowait(data.decode("utf-8", errors="replace"))

    async def _drain_loop(self) -> None:
        try:
            while True:
                item = await self.queue.get()
                if item is None:
                    break
                if self.conn.closed:
                    break
                await _ws_send_json(self.websocket, {"type": "output", "data": item})
        finally:
            self._closed_event.set()

    async def feed(self, data: str) -> None:
        fd = self.master_fd
        if fd is None or not data:
            return
        try:
            view = memoryview(data.encode("utf-8", errors="replace"))
            while view:
                written = os.write(fd, view)
                view = view[written:]
        except OSError:
            pass

    async def wait_closed(self) -> None:
        await self._closed_event.wait()
        proc = self.proc
        if proc is not None:
            with contextlib.suppress(Exception):
                self.returncode = await asyncio.wait_for(proc.wait(), timeout=2.0)
            if self.returncode is None:
                self.returncode = proc.returncode

    async def aclose(self) -> None:
        fd = self.master_fd
        self.master_fd = None
        if self.loop is not None and fd is not None:
            with contextlib.suppress(Exception):
                self.loop.remove_reader(fd)
        proc = self.proc
        if proc is not None and proc.returncode is None:
            with contextlib.suppress(Exception):
                proc.terminate()
            try:
                await asyncio.wait_for(proc.wait(), timeout=1.5)
            except Exception:  # noqa: BLE001
                with contextlib.suppress(Exception):
                    proc.kill()
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        if self._drain_task is not None and not self._drain_task.done():
            self._drain_task.cancel()
            with contextlib.suppress(Exception):
                await self._drain_task


# ---------------------------------------------------------------------------
# Loop pesan terminal
# ---------------------------------------------------------------------------
def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, num))


async def _terminal_loop(websocket: WebSocket, conn: TerminalConnection, backend: Any) -> None:
    try:
        idle = float(config.cfg_get("terminal.idle_timeout_seconds", 900) or 0)
    except (TypeError, ValueError):
        idle = 900.0
    while not conn.closed:
        try:
            if idle > 0:
                message = await asyncio.wait_for(websocket.receive(), timeout=idle)
            else:
                message = await websocket.receive()
        except asyncio.TimeoutError:
            await _ws_send_json(
                websocket, {"type": "error", "message": "Terminal ditutup karena tidak ada aktivitas."}
            )
            with contextlib.suppress(Exception):
                await websocket.close(code=4408)
            break
        except WebSocketDisconnect:
            break
        except Exception:  # noqa: BLE001
            break
        if message.get("type") == "websocket.disconnect":
            break
        raw = message.get("text")
        if raw is None:
            data = message.get("bytes")
            if not data:
                continue
            try:
                raw = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if not isinstance(payload, dict):
            continue
        mtype = payload.get("type")
        if mtype == "input":
            data = payload.get("data")
            if isinstance(data, str) and data:
                await backend.feed(data)
        elif mtype == "resize":
            cols = _clamp_int(payload.get("cols"), 20, 400, 100)
            rows = _clamp_int(payload.get("rows"), 5, 200, 30)
            backend.resize(cols, rows)
        elif mtype == "ping":
            await _ws_send_json(websocket, {"type": "pong"})


# ---------------------------------------------------------------------------
# Route: /ws/terminal
# ---------------------------------------------------------------------------
@router.websocket("/ws/terminal")
async def ws_terminal(websocket: WebSocket) -> None:
    if not _origin_ok(websocket):
        with contextlib.suppress(Exception):
            await websocket.close(code=4403)
        return
    session = _session_from_websocket(websocket)
    if session is None:
        with contextlib.suppress(Exception):
            await websocket.close(code=4401)
        return

    await websocket.accept()
    conn = TerminalConnection(websocket, session)
    register_terminal(conn)
    backend: Any = None
    try:
        wants_full = bool(session.get("full_shell"))
        if wants_full and POSIX_SHELL_AVAILABLE:
            shell = PosixShell(conn, websocket)
            try:
                await shell.start()
                backend = shell
                conn.backend = shell
                await _ws_send_json(websocket, {"type": "mode", "mode": "full"})
            except Exception as exc:  # noqa: BLE001
                log.warning("gagal memulai full shell: %s", exc)
                await _ws_send_json(
                    websocket,
                    {"type": "error", "message": f"Gagal memulai Full Shell: {exc}. Menggunakan Safe Console."},
                )
                wants_full = False
                shell = None
        if backend is None:
            if wants_full and not POSIX_SHELL_AVAILABLE:
                await _ws_send_json(
                    websocket,
                    {
                        "type": "error",
                        "message": "Full Shell hanya tersedia di POSIX (Linux/Termux). Menggunakan Safe Console.",
                    },
                )
            console = SafeConsole(conn, websocket)
            backend = console
            conn.backend = console
            await _ws_send_json(websocket, {"type": "mode", "mode": "safe"})
            await console.start()
            await _terminal_loop(websocket, conn, console)
        else:
            recv_task = asyncio.create_task(_terminal_loop(websocket, conn, backend))
            exit_task = asyncio.create_task(backend.wait_closed())
            done, pending = await asyncio.wait({recv_task, exit_task}, return_when=asyncio.FIRST_COMPLETED)
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            if exit_task in done and not conn.closed:
                code = backend.returncode if backend.returncode is not None else 0
                await _ws_send_json(websocket, {"type": "exit", "code": int(code)})
                with contextlib.suppress(Exception):
                    await websocket.close(code=1000)
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        log.warning("terminal websocket error: %s", exc)
    finally:
        conn.closed = True
        unregister_terminal(conn)
        if backend is not None:
            with contextlib.suppress(Exception):
                await backend.aclose()


# ---------------------------------------------------------------------------
# Route: /ws/jobs & /ws/jobs/{scan_id}
# ---------------------------------------------------------------------------
async def _queue_sender(websocket: WebSocket, queue: asyncio.Queue) -> None:
    while True:
        event = await queue.get()
        ok = await _ws_send_json(websocket, event)
        if not ok:
            return


async def _ws_receiver(websocket: WebSocket) -> None:
    while True:
        message = await websocket.receive()
        if message.get("type") == "websocket.disconnect":
            return
        raw = message.get("text")
        if raw is None:
            continue
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError):
            continue
        if isinstance(payload, dict) and payload.get("type") == "ping":
            await _ws_send_json(websocket, {"type": "pong"})


def _public_job_row(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if not row:
        return row
    row = dict(row)
    options = row.get("options")
    if isinstance(options, dict) and "_nik_result" in options:
        options = dict(options)
        options.pop("_nik_result", None)
        row["options"] = options
        row["has_nik_result"] = True
    return row


@router.websocket("/ws/jobs")
async def ws_jobs(websocket: WebSocket) -> None:
    if not _origin_ok(websocket):
        with contextlib.suppress(Exception):
            await websocket.close(code=4403)
        return
    session = _session_from_websocket(websocket)
    if session is None:
        with contextlib.suppress(Exception):
            await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = manager.subscribe(None)
    sender = asyncio.create_task(_queue_sender(websocket, queue))
    receiver = asyncio.create_task(_ws_receiver(websocket))
    try:
        await _ws_send_json(websocket, {"type": "hello", "jobs": manager.list_live()})
        done, pending = await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
        await _cancel_tasks(list(pending))
    finally:
        manager.unsubscribe(queue, None)
        await _cancel_tasks([sender, receiver])


@router.websocket("/ws/jobs/{scan_id}")
async def ws_job(websocket: WebSocket, scan_id: int) -> None:
    if not _origin_ok(websocket):
        with contextlib.suppress(Exception):
            await websocket.close(code=4403)
        return
    session = _session_from_websocket(websocket)
    if session is None:
        with contextlib.suppress(Exception):
            await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = manager.subscribe(scan_id)
    sender: asyncio.Task | None = None
    receiver: asyncio.Task | None = None
    try:
        row = manager.scan_row(scan_id)
        if row is None:
            await _ws_send_json(websocket, {"type": "error", "message": f"Scan #{scan_id} tidak ditemukan."})
            with contextlib.suppress(Exception):
                await websocket.close(code=4404)
            return
        job = manager.get(scan_id)
        logs = list(job.logs) if job is not None else []
        await _ws_send_json(
            websocket,
            {
                "type": "init",
                "scan_id": scan_id,
                "job": _public_job_row(row),
                "logs": logs,
                "live": job is not None and job.status in ("queued", "running"),
            },
        )
        if job is not None and job.status in ("done", "failed", "cancelled"):
            await _ws_send_json(
                websocket,
                {
                    "type": "done",
                    "scan_id": scan_id,
                    "status": job.status,
                    "findings_count": job.findings_count,
                    "assets_count": job.assets_count,
                    "error": job.error,
                },
            )
        sender = asyncio.create_task(_queue_sender(websocket, queue))
        receiver = asyncio.create_task(_ws_receiver(websocket))
        done, pending = await asyncio.wait({sender, receiver}, return_when=asyncio.FIRST_COMPLETED)
        await _cancel_tasks(list(pending))
    finally:
        manager.unsubscribe(queue, scan_id)
        tasks = [t for t in (sender, receiver) if t is not None]
        await _cancel_tasks(tasks)


__all__ = [
    "router",
    "POSIX_SHELL_AVAILABLE",
    "close_terminals_for_session",
    "close_terminals_except",
    "close_all_terminals",
    "active_terminal_count",
    "SafeConsole",
    "TerminalConnection",
]
