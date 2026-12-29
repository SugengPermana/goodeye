#!/usr/bin/env bash
# ============================================================================
# Goods Eye v2 — launcher CLI (Termux / Linux / macOS / WSL / Git Bash)
# Goods Eye · Developed by Geng
#
# Pemakaian:
#   bash goodseye.sh                 -> buka CLI interaktif (banner + menu)
#   bash goodseye.sh scan ...        -> jalankan perintah CLI langsung
#   bash goodseye.sh --setup         -> buat .venv + pasang dependency, lalu buka CLI
#   bash goodseye.sh --setup --version
#
# Env opsional:
#   GOODSEYE_PYTHON=/path/python     -> paksa interpreter Python tertentu
#   GOODSEYE_HOME=/path/data         -> lokasi data runtime (default ~/.goodseye)
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

say() { printf '%s\n' "$*"; }
die() { printf 'goodseye.sh: %s\n' "$*" >&2; exit 2; }

is_termux() {
  [ -n "${TERMUX_VERSION:-}" ] && return 0
  case "${PREFIX:-}" in
    *com.termux*) return 0 ;;
  esac
  return 1
}

find_python() {
  if [ -n "${GOODSEYE_PYTHON:-}" ]; then
    if [ -x "$GOODSEYE_PYTHON" ] || command -v "$GOODSEYE_PYTHON" >/dev/null 2>&1; then
      printf '%s\n' "$GOODSEYE_PYTHON"
      return 0
    fi
    die "GOODSEYE_PYTHON tidak ditemukan / tidak executable: $GOODSEYE_PYTHON"
  fi

  local cand
  for cand in ".venv/bin/python" "venv/bin/python"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done

  case "$(uname -s 2>/dev/null || echo unknown)" in
    MINGW*|MSYS*|CYGWIN*)
      for cand in ".venv/Scripts/python.exe" "venv/Scripts/python.exe"; do
        if [ -x "$cand" ]; then
          printf '%s\n' "$cand"
          return 0
        fi
      done
      ;;
  esac

  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      printf '%s\n' "$cand"
      return 0
    fi
  done

  for cand in ".venv/Scripts/python.exe" "venv/Scripts/python.exe"; do
    if [ -x "$cand" ]; then
      printf '%s\n' "$cand"
      return 0
    fi
  done
  return 1
}

python_ok() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}

check_env() {
  "$1" - <<'PYCODE'
import importlib
import sys

required = ["goodseye.cli", "httpx", "dns", "bs4", "yaml", "argon2", "cryptography", "phonenumbers"]
failed = False
for name in required:
    try:
        importlib.import_module(name)
    except Exception as exc:  # noqa: BLE001
        failed = True
        print(f"  - {name}: {type(exc).__name__}: {exc}", file=sys.stderr)
raise SystemExit(1 if failed else 0)
PYCODE
}

bootstrap() {
  local base_py py=""
  base_py="$(command -v python3 || command -v python || true)"
  [ -n "$base_py" ] || die "Python 3.11+ tidak ditemukan. Termux: bash scripts/termux_setup.sh"
  if ! python_ok "$base_py"; then
    die "Python yang ditemukan ($base_py) bukan 3.11+. Pasang Python 3.11+ dulu."
  fi

  say "==> [1/3] Membuat virtualenv .venv"
  "$base_py" -m venv .venv || die "Gagal membuat .venv. Debian/Ubuntu: sudo apt install python3-venv; Termux: pkg install python"

  if [ -x ".venv/bin/python" ]; then
    py=".venv/bin/python"
  elif [ -x ".venv/Scripts/python.exe" ]; then
    py=".venv/Scripts/python.exe"
  fi
  [ -n "$py" ] || die "Interpreter di .venv tidak ditemukan setelah venv dibuat."

  say "==> [2/3] Memasang dependency"
  "$py" -m pip install --upgrade pip wheel
  if is_termux; then
    "$py" -m pip install -r requirements-termux.txt
  else
    "$py" -m pip install -r requirements.txt
  fi

  say "==> [3/3] Memasang Goods Eye (editable, --no-deps)"
  "$py" -m pip install -e . --no-deps

  if [ $# -gt 0 ]; then
    say "==> Selesai. Menjalankan: goodseye $*"
  else
    say "==> Selesai. Membuka CLI interaktif..."
  fi
}

if [ "${1:-}" = "--setup" ] || [ "${1:-}" = "setup" ]; then
  shift
  bootstrap "$@"
fi

PY="$(find_python)" || {
  cat >&2 <<'EOF'
goodseye.sh: Python 3.11+ tidak ditemukan.

  Termux : bash scripts/termux_setup.sh
  Laptop : pasang Python 3.11+, lalu jalankan: bash goodseye.sh --setup
EOF
  exit 2
}

if ! python_ok "$PY"; then
  die "Interpreter ($PY) bukan Python 3.11+. Set GOODSEYE_PYTHON atau jalankan: bash goodseye.sh --setup"
fi

if ! CHECK_OUT="$(check_env "$PY" 2>&1)"; then
  printf '%s\n' "$CHECK_OUT" >&2
  cat >&2 <<EOF
goodseye.sh: dependency Goods Eye belum lengkap untuk interpreter: $PY

  Jalankan: bash goodseye.sh --setup
  (Termux) : bash scripts/termux_setup.sh
EOF
  exit 2
fi

exec "$PY" -m goodseye "$@"
