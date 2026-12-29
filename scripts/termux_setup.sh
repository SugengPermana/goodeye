#!/usr/bin/env bash
# Goods Eye v2 — setup otomatis di Termux (Android)
# Goods Eye · Developed by Geng
#
# Pemakaian (dari root repo):
#   bash scripts/termux_setup.sh
set -euo pipefail

cd "$(dirname "$0")/.."

echo "==> [1/4] Paket sistem Termux"
if command -v pkg >/dev/null 2>&1; then
  pkg update -y || true
  if ! pkg install -y python clang make openssl libffi libxml2 libxslt rust binutils git tmux termux-api; then
    echo "    Sebagian paket tidak tersedia, mencoba set minimal..."
    pkg install -y python clang make openssl libffi libxml2 libxslt rust binutils git tmux
  fi
else
  echo "    'pkg' tidak ditemukan — skrip ini untuk Termux. Lanjutkan dengan Python yang ada."
fi

echo "==> [2/4] pip, wheel, dan dependency Python (CLI)"
python -m pip install --upgrade pip wheel
python -m pip install -r requirements-termux.txt

echo "==> [3/4] Pasang Goods Eye (editable, --no-deps)"
python -m pip install -e . --no-deps

echo "==> [4/4] Verifikasi"
goodseye --version

cat <<'EOF'

Selesai. Langkah berikutnya:

  bash goodseye.sh                    # buka CLI interaktif (banner + menu bernomor)
  goodseye                            # sama, jika entry point ada di PATH Termux
  goodseye init                       # opsional: buat user admin + 2FA TOTP
  goodseye scan https://example.com --profile web-full --scope example.com

Tips Termux:
- Untuk scan lama: `termux-wake-lock` lalu jalankan di dalam `tmux new -s goodseye`.
- Konfigurasi OOB, API key, dan default scan ada di menu 13 (Pengaturan).
- Jika cryptography/argon2-cffi gagal dikompilasi, cek `pkg search cryptography`
  dan `pkg search argon2`, pasang paket yang cocok, lalu ulangi
  `python -m pip install -e . --no-deps`.
EOF
