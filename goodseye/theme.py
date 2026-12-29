"""Tema CLI Goods Eye: banner ASCII bersayap neon hijau + teks putih.

Warna banner memakai ``\\033[1;32m`` (hijau neon / Matrix), sedangkan teks di
bawah banner memakai putih. Banner menyesuaikan lebar terminal: lebar penuh
(78 kolom) untuk terminal desktop, versi ringkas untuk layar sempit, dan versi
mini untuk layar HP yang sangat sempit.
"""
from __future__ import annotations

import os
import shutil
import sys
from typing import Any

from . import APP_NAME, CREDIT, __version__

# Kode ANSI eksplisit sesuai permintaan: hijau neon untuk banner, putih untuk teks.
NEON_GREEN = "\033[1;32m"
WHITE = "\033[1;37m"
WHITE_DIM = "\033[0;37m"
RESET = "\033[0m"

# ---------------------------------------------------------------------------
# ASCII art
# ---------------------------------------------------------------------------
# Wordmark "GOODS EYE" (gaya slant) lebar 52 kolom.
_WORD = [
    r"   ______                 __        ______",
    r"  / ____/___  ____  ____/ /_______ / ____/_  _____",
    r" / / __/ __ \/ __ \/ __  / ___/ _ \/ __/ / / / / _ \ ",
    r"/ /_/ / /_/ / /_/ / /_/ (__  )  __/ /___/ /_/ /  __/",
    r"\____/\____/\____/\__,_/____/\___/_____/\__, /\___/",
    r"                                        /____/",
]

# Sayap kiri untuk banner lebar (12 kolom x 9 baris); sisi kanan dicerminkan.
_WIDE_WING = [
    r"     /\     ",
    r"    /  \    ",
    r"   / /\ \   ",
    r"  / /  \ \  ",
    r" / /    \ \ ",
    r"/ /  /\  \ \ ",
    r"\ \  \/  / /",
    r" \ \    / / ",
    r"  \_\  /_/  ",
]

# Versi ringkas: wordmark kecil 53 kolom + sayap 6 kolom (total 69 kolom).
_COMPACT_WORD = [
    r"  ____   ___   ___  ____  ____    _____ __  __ _____ ",
    r" / ___| / _ \ / _ \|  _ \/ ___|  | ____|\ \/ /| ____|",
    r"| |  _ | | | | | | | | | \___ \  |  _|   \  / |  _|  ",
    r"| |_| || |_| | |_| | |_| |___) | | |___  /  \ | |___ ",
    r" \____| \___/ \___/|____/|____/  |_____|/_/\_\|_____|",
]

_COMPACT_WING = [
    r"  /\  ",
    r" /  \ ",
    r"/ /\ \ ",
    r"\ \/ /",
    r" \  / ",
    r"  \/  ",
]

_MINI_WING = [
    r"  /\  ",
    r" /  \ ",
    r"/ /\ \ ",
    r"\ \/ /",
    r" \  / ",
    r"  \/  ",
]

_MINI_TEXT = "G O O D S   E Y E"


def _mirror(line: str) -> str:
    return line[::-1].translate(str.maketrans({"/": "\\", "\\": "/"}))


def _wide_art() -> list[str]:
    wing = [line.ljust(12)[:12] for line in _WIDE_WING]
    word = [line.ljust(52)[:52] for line in _WORD]
    rows: list[str] = []
    for r in range(9):
        center = word[r - 2] if 2 <= r <= 7 else " " * 52
        rows.append(wing[r] + " " + center + " " + _mirror(wing[r]))
    return rows


def _compact_art() -> list[str]:
    wing = [line.ljust(6)[:6] for line in _COMPACT_WING]
    word = [line.ljust(53)[:53] for line in _COMPACT_WORD]
    rows: list[str] = []
    for r in range(6):
        center = word[r - 1] if 1 <= r <= 5 else " " * 53
        rows.append(wing[r] + "  " + center + "  " + _mirror(wing[r]))
    return rows


def _mini_art() -> list[str]:
    wing = [line.ljust(6)[:6] for line in _MINI_WING]
    center = _MINI_TEXT.center(17)
    rows: list[str] = []
    for r in range(6):
        text = center if r == 2 else " " * 17
        rows.append(wing[r] + "  " + text + "  " + _mirror(wing[r]))
    return rows


_ART_WIDE = _wide_art()
_ART_COMPACT = _compact_art()
_ART_MINI = _mini_art()


def enable_windows_ansi() -> None:
    """Aktifkan dukungan escape ANSI di console Windows lama."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:  # noqa: BLE001
        pass


def color_enabled(stream: Any = None) -> bool:
    """Apakah output ANSI boleh dipakai (menghormati NO_COLOR dan non-TTY)."""
    env = os.environ.get("GOODSEYE_COLOR", "").strip().lower()
    if env in ("1", "true", "yes", "on", "always"):
        return True
    if env in ("0", "false", "no", "off", "never"):
        return False
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "").strip().lower() == "dumb":
        return False
    stream = stream if stream is not None else sys.stdout
    try:
        return bool(stream.isatty())
    except Exception:  # noqa: BLE001
        return False


def terminal_width(default: int = 100) -> int:
    """Lebar terminal efektif (menghormati env COLUMNS)."""
    env_cols = os.environ.get("COLUMNS", "").strip()
    if env_cols.isdigit():
        value = int(env_cols)
        if value > 0:
            return value
    try:
        return int(shutil.get_terminal_size(fallback=(default, 30)).columns) or default
    except Exception:  # noqa: BLE001
        return default


def paint(text: str, color: str, *, enabled: bool = True) -> str:
    return f"{color}{text}{RESET}" if enabled else text


def select_art(width: int) -> tuple[list[str], int, str]:
    """Pilih varian banner sesuai lebar terminal."""
    if width >= 78:
        return _ART_WIDE, 78, "CLI SECURITY TESTING TOOLKIT  //  TERMUX · LINUX · MACOS · WSL"
    if width >= 69:
        return _ART_COMPACT, 69, "CLI Toolkit · Termux / Linux / macOS / WSL"
    return _ART_MINI, 33, "CLI · Termux / Linux / macOS"


def banner_lines(width: int | None = None) -> tuple[list[str], list[str], int]:
    """Return (baris_art, baris_teks, lebar_blok) tanpa kode ANSI."""
    cols = terminal_width() if width is None else int(width)
    art, block_width, subtitle = select_art(cols)
    art_out = [line.rstrip() for line in art]
    if block_width < 69:
        # Layar HP sempit: pecah judul agar tetap muat di bawah banner mini.
        text_out = [f"{APP_NAME} v{__version__}", CREDIT, subtitle]
    else:
        title = f"{APP_NAME} v{__version__}  ·  {CREDIT}"
        text_out = [title, subtitle]
    return art_out, text_out, block_width


def render_banner(width: int | None = None, *, color: bool | None = None) -> str:
    """Render banner lengkap: ASCII bersayap hijau neon + teks putih."""
    cols = terminal_width() if width is None else int(width)
    use_color = color_enabled() if color is None else bool(color)
    if use_color:
        enable_windows_ansi()
    art, texts, block_width = banner_lines(cols)
    # Pusatkan blok di terminal (maksimal 12 kolom indentasi agar tetap rapi).
    block_pad = max(0, (cols - block_width) // 2)
    block_pad = min(block_pad, 12)

    lines: list[str] = []
    for line in art:
        raw = (" " * block_pad) + line
        if use_color:
            lines.append(f"{NEON_GREEN}{raw.rstrip()}{RESET}")
        else:
            lines.append(raw.rstrip())
    text_pad = block_pad + max(0, (block_width - max(len(t) for t in texts)) // 2)
    lines.append("")
    for line in texts:
        if use_color:
            lines.append(f"{WHITE}{' ' * text_pad}{line}{RESET}")
        else:
            lines.append(f"{' ' * text_pad}{line}")
    return "\n".join(lines)


def print_banner(stream: Any = None, width: int | None = None, *, color: bool | None = None) -> None:
    target = stream if stream is not None else sys.stdout
    use_color = color_enabled(target) if color is None else bool(color)
    text = render_banner(width=width, color=use_color)
    print(text, file=target)
