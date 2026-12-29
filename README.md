# Goods Eye v2

**Goods Eye** — toolkit *security testing* / *bug bounty* modular berbasis **CLI + bash** yang berjalan di **Termux (Android)**, Linux, macOS, WSL, Windows, dan Git Bash. Antarmuka utamanya adalah shell interaktif bernomor dengan banner ASCII neon hijau bersayap, ditambah perintah CLI langsung untuk scripting dan otomasi.

**Goods Eye · Developed by Geng** · versi `2.0.0` · Python 3.11+

> Dashboard web/PWA sudah dipensiunkan dari antarmuka utama. Semua alur operator — scan, recon, source review, NIK offline, scope, laporan, OOB, monitoring, pengaturan — tersedia lewat terminal. Modul backend web lama (`goodseye/web/`) hanya dipertahankan untuk kompatibilitas suite test yang sudah ada.

---

## Fitur

- **CLI interaktif + banner**: `bash goodseye.sh` atau `goodseye` membuka menu bernomor yang ramah layar HP; banner ASCII bersayap warna hijau neon (`\033[1;32m`) dengan teks di bawahnya berwarna putih; menyesuaikan lebar terminal (78 / 69 / 33 kolom).
- **Perintah CLI langsung**: semua aksi bisa dipanggil non-interaktif (`goodseye scan ...`, `goodseye nik ...`) untuk scripting/cron.
- **Core engine**: scope allowlist per engagement, HTTP client dengan delay/jitter/retry/proxy, auth profile terenkripsi (bearer, API key, basic, cookie, form login, OAuth2), job manager, temuan + severity, OOB callback, diff snapshot, template engine YAML, wordlist.
- **Recon**: DNS, WHOIS/RDAP, enumerasi subdomain (pasif + brute-force wordlist), deteksi subdomain takeover, Wayback, `robots.txt`/`sitemap.xml`.
- **OSINT**: email discovery + breach (HIBP opsional), GitHub secret scanning, enumerasi cloud bucket read-only (AWS/GCS/Azure/DigitalOcean/Backblaze/R2), intel IP/username/telepon, dan **analisis NIK Indonesia offline**.
- **Network**: TCP connect port scan (`top1000` atau daftar kustom), banner grabbing, inspeksi TLS, pemeriksaan eksposur layanan read-only (Docker API, Kubernetes, Jenkins, Redis, Mongo, Elasticsearch, FTP anonymous, dsb.).
- **Web scan**: fingerprint teknologi, crawler, content discovery berbasis wordlist + ekstensi sesuai stack, vhost discovery, analisis JS/source map, GraphQL, API fuzzing (OpenAPI/Swagger), dan template YAML bawaan.
- **Vulnerability**: checks pasif + aktif non-destruktif, blind SSRF/command injection via OOB, JWT analyzer (klaim, `alg:none`, weak secret offline, `kid`), pemeriksaan spesifik PHP/JS/Go/Python.
- **Source review**: SAST-lite multi-bahasa (PHP, JavaScript, TypeScript, Go, Python), secret scanning (termasuk riwayat git), SCA via OSV.dev (`--no-sca` untuk mode offline).
- **Diff, monitor & alert**: snapshot aset per scan, diff added/removed/changed, monitor terjadwal (`monitor run-due` untuk cron), kanal notifikasi Telegram/Discord/Slack/webhook/SMTP terenkripsi.
- **Laporan**: HTML self-contained, JSON, Markdown, plus laporan diff; evidence diredaksi.
- **Akun & rahasia**: Argon2id, 2FA TOTP opsional + recovery code (`goodseye init`), enkripsi at-rest (Fernet) untuk auth profile, API key integrasi, dan kanal notifikasi. CLI lokal tidak mewajibkan login.
- **Utilitas**: encode/decode (Base64, URL, hex, HTML, ROT13, binary), JWT inspect, hash + identifikasi hash, HMAC, payload cheatsheet, dork builder.

---

## Struktur Proyek

```text
Goods-Eye/
├─ goodseye/
│  ├─ cli.py · shell.py · theme.py        # CLI langsung, CLI interaktif, banner ANSI
│  ├─ config.py · db.py · auth.py · crypto.py
│  ├─ core/           # scope, http, jobs, findings, ratelimit, oob, diff, templates, tech, authprofiles, ...
│  ├─ modules/
│  │  ├─ recon/ · osint/ · network/ · webscan/ · vuln/ · source/ · monitor/ · utils/ · report/
│  ├─ data/           # ports.json, wilayah.json, wordlists/
│  ├─ plugins/        # loader.py, schema.py, templates/*.yaml
│  └─ web/            # backend web lama (warisan, bukan antarmuka utama)
├─ wordlists/         # buckets, paths-*, subdomains, jwt-secrets, usernames, passwords
├─ tests/             # pytest suite (offline/mock transport)
├─ scripts/           # termux_setup.sh, docker/Dockerfile, build_*.py
├─ goodseye.sh        # launcher bash: Termux / Linux / macOS / WSL / Git Bash
├─ docker-compose.yml # CLI-first (tanpa port web)
├─ .gitignore         # aturan khusus artefak runtime & secret repo ini
├─ pyproject.toml · requirements.txt · requirements-termux.txt
├─ docs.md · README.md
```

Data runtime berada di `~/.goodseye/` (bisa diubah dengan env `GOODSEYE_HOME`): `db.sqlite`, `config.json`, `key`, `reports/`, `logs/`, `templates/`.

---

## Instalasi

### Cara cepat — bash launcher (Termux / Linux / macOS / WSL / Git Bash)

```bash
bash goodseye.sh --setup     # buat .venv + pasang dependency + editable install, lalu buka CLI
bash goodseye.sh             # buka CLI interaktif (banner + menu)
bash goodseye.sh --version
bash goodseye.sh scan https://example.com --profile web-full --scope example.com
```

`goodseye.sh` otomatis mendeteksi Python di `.venv`, lalu `python3`/`python`. Untuk memaksa interpreter tertentu:

```bash
GOODSEYE_PYTHON=/path/ke/python bash goodseye.sh
```

### Android (Termux)

Gunakan Termux dari F-Droid/GitHub (bukan Play Store). Dari root repo:

```bash
bash scripts/termux_setup.sh
```

Atau manual:

```bash
pkg update && pkg upgrade
pkg install python clang make openssl libffi libxml2 libxslt rust binutils git tmux termux-api
termux-setup-storage
python -m pip install --upgrade pip wheel
python -m pip install -r requirements-termux.txt
python -m pip install -e . --no-deps
bash goodseye.sh
```

Dependency CLI sengaja tidak memasang FastAPI/uvicorn/websockets lagi (`requirements-termux.txt` hanya berisi dependensi inti), sehingga lebih ringan dan menghindari kompilasi `uvloop`/`httptools` yang sering gagal di Android.

### Laptop — Windows / Linux / macOS

```powershell
# Windows PowerShell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip wheel
pip install -r requirements.txt
pip install -e .
goodseye
```

```bash
# Linux / macOS / WSL
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip wheel
pip install -r requirements.txt
pip install -e .
goodseye
```

Di Git Bash (Windows), `bash goodseye.sh` akan memakai `.venv/Scripts/python.exe` bila ada.

### VPS / Docker (opsional, direkomendasikan untuk OPSEC)

Image Docker sekarang CLI-first: tidak ada port web yang dibuka, data tersimpan di volume `goodseye-data` (`GOODSEYE_HOME=/data`).

```bash
docker compose build
docker compose run --rm goodseye                                  # CLI interaktif
docker compose run --rm goodseye --version
docker compose run --rm goodseye scan https://example.com --profile web-full --scope example.com
docker compose run --rm goodseye monitor run-due                  # dipanggil cron di host
```

Container memakai entrypoint `goodseye`, jadi argumen setelah nama service diteruskan langsung ke CLI. Untuk scan yang butuh OOB callback atau target internal, atur jaringan/volume sesuai kebutuhan; jangan expose port apa pun ke internet.

---

## Menjalankan CLI

```bash
bash goodseye.sh
# atau jika entry point `goodseye` sudah ada di PATH:
goodseye
```

Tanpa argumen di terminal TTY, Goods Eye menampilkan banner lalu membuka **CLI interaktif**:

```text
      /\                                                                /\
     /  \                                                              /  \
    / /\ \       ______                 __        ______              / /\ \
   / /  \ \     / ____/___  ____  ____/ /_______ / ____/_  _____     / /  \ \
  / /    \ \   / / __/ __ \/ __ \/ __  / ___/ _ \/ __/ / / / / _ \  / /    \ \
 / /  /\  \ \ / /_/ / /_/ / /_/ / /_/ (__  )  __/ /___/ /_/ /  __/ / /  /\  \ \
 \ \  \/  / / \____/\____/\____/\__,_/____/\___/_____/\__, /\___/  \ \  \/  / /
  \ \    / /                                          /____/        \ \    / /
   \_\  /_/                                                          \_\  /_/

         Goods Eye v2.0.0 · Developed by Geng
         CLI SECURITY TESTING TOOLKIT // TERMUX · LINUX · MACOS · WSL
```

- **Banner**: ASCII art hijau neon (`\033[1;32m`) dengan sayap di kiri-kanan; teks di bawah banner putih (`\033[1;37m`).
- **Responsif**: 3 tier otomatis — lebar 78 kolom (desktop), 69 kolom (terminal sedang), 33 kolom (layar HP sempit).
- **Warna**: otomatis mati saat output bukan TTY, `NO_COLOR` diset, atau `TERM=dumb`. Paksa dengan `GOODSEYE_COLOR=always` atau `GOODSEYE_COLOR=never`.
- **Non-interaktif**: bila stdin/stdout bukan TTY (mis. piped/cron), tanpa argumen Goods Eye menampilkan banner + `--help` saja. Set `GOODSEYE_NO_SHELL=1` untuk memaksa mode itu di TTY. Gunakan `goodseye shell` untuk selalu membuka shell.

Di dalam shell interaktif:

- Ketik **nomor menu** (1–15) untuk membuka submenu, `0` untuk keluar, `m` untuk menu utama, `banner` untuk cetak ulang banner, `clear` untuk bersihkan layar.
- Atau ketik **perintah CLI langsung** tanpa awalan `goodseye`, misalnya `scan example.com --profile recon-fast --scope example.com`, `nik scan --nik 3201011505900001 --name "Budi"`, `scope list`. Awalan `goodseye ...` juga diterima.
- Submenu `0`/`b` kembali, `q` kembali ke menu utama.

### Menu CLI interaktif

| No | Menu | Isi |
|----|------|-----|
| 1 | Scan & Recon | scan dengan profil, recon cepat, daftar profil, NIK scan |
| 2 | Source Code Review | SAST + secret + SCA (opsional `--no-sca` offline) |
| 3 | NIK Analyzer (offline) | scan NIK satu/batch file, cari kode wilayah |
| 4 | Scope & Engagement | lihat/tambah/hapus scope, ringkasan engagement |
| 5 | Riwayat Scan, Temuan & Aset | daftar scan, detail temuan/aset, cari temuan, riwayat code scan |
| 6 | Laporan & Diff | buat laporan HTML/JSON/MD, diff dua scan |
| 7 | Template YAML | daftar, validasi, impor, enable/disable |
| 8 | OOB / Callback | status, tes, session, interaksi, tutup session |
| 9 | Monitoring & Alert | monitor, kanal notifikasi Telegram/Discord/Slack/Webhook/SMTP, tes kirim |
| 10 | Auth Profiles | daftar, tambah (bearer/API key/basic/cookie/header/form/OAuth2), hapus |
| 11 | OSINT & Intel | email/breach, GitHub secrets, cloud buckets, intel IP/username/phone, NIK |
| 12 | Utilitas | encode/decode, JWT inspect, hash, identifikasi hash, HMAC, payload, dork |
| 13 | Pengaturan | default scan, OOB, integrasi API key (terenkripsi) |
| 14 | Profil Scan | daftar profil yang tersedia |
| 15 | Akun & Inisialisasi | status akun/data, `init`, reset password / nonaktifkan 2FA |

### Keamanan & etika pengujian

- Scan hanya dijalankan terhadap target yang berada dalam **scope allowlist** engagement dan tidak keluar dari allowlist. Pastikan Anda memiliki izin eksplisit sebelum memindai target apa pun.
- Pengujian aktif bersifat non-destruktif; fitur tulis pada uji bucket dan template intrusif memerlukan opt-in eksplisit.
- Secret (API key, token, cookie, password kanal notifikasi) dienkripsi at-rest dengan `~/.goodseye/key` dan dimasking di tampilan/log/laporan.
- Jangan pernah commit `~/.goodseye/`, `db.sqlite`, `key`, `config.json`, `.env`, atau file laporan/ekspor NIK ke Git. `.gitignore` repo ini sudah menandai pola-pola tersebut.
- Untuk OPSEC lebih lengkap (VPS/VPN, exit node, OOB, Termux), baca [docs.md](./docs.md); `scan.proxy` tidak mencakup koneksi TCP mentah/DNS.

---

## Perintah CLI

```bash
# Interaktif & info
goodseye                                            # CLI interaktif (TTY) atau bantuan
goodseye shell                                      # paksa buka CLI interaktif
goodseye --version
goodseye profiles
goodseye --help

# Akun (opsional untuk CLI lokal)
goodseye init [--username geng] [--no-2fa]
goodseye reset-password [--username geng] [--disable-2fa]

# Scope
goodseye scope add --engagement klien-a --target example.com --type domain
goodseye scope list [--engagement klien-a] [--json]
goodseye scope remove <id>

# Recon & scan
goodseye recon example.com --scope example.com
goodseye scan https://example.com --profile web-full --scope example.com
goodseye scan https://api.example.com --profile api-full --engagement klien-a --auth-profile userA

# Laporan & diff
goodseye report <scan_id> --format html|json|md [--out-dir DIR] [--no-assets] [--no-diff] [--stdout]
goodseye diff [--engagement klien-a] [--from 12] [--to 15] [--format html|json|md] [--json]

# Auth profile terenkripsi
goodseye auth-profile add userA --bearer "..."
goodseye auth-profile add admin --cookie "session=..."
goodseye auth-profile list [--json]
goodseye auth-profile remove userA

# OOB (konfigurasi provider di menu 13 / Pengaturan)
goodseye oob status | sessions | interactions | test | close <id>

# OSINT
goodseye osint email --domain example.com [--url https://example.com] [--breach] [--gravatar]
goodseye osint github --org example [--token "$GH_TOKEN"]
goodseye osint buckets --name example --providers aws,gcs,azure,digitalocean,backblaze,r2 [--allow-write]
goodseye osint intel ip 1.2.3.4 [--deep]
goodseye osint intel username geng
goodseye osint intel phone +62812xxxx

# NIK offline (tanpa lookup nama)
goodseye nik scan --nik 3201011505900001 --name "Budi Santoso" --json
goodseye nik scan --file data-nik.csv --csv --out hasil-nik.csv
goodseye nik regions -q "Jakarta"

# Monitoring (kanal notifikasi diatur di menu 9 -> 8)
goodseye monitor add --engagement klien-a --interval 24h --notify telegram
goodseye monitor list [--json]
goodseye monitor enable <id> | disable <id> | remove <id>
goodseye monitor run <id> | run-due | alerts

# Template YAML
goodseye templates list [--tags php] [--severity high] [--enabled-only] [--json]
goodseye templates validate ./my-check.yaml
goodseye templates import ./my-check.yaml
goodseye templates enable <template_id> | disable <template_id>

# Source review
goodseye code scan ./repo --lang auto [--no-sca] [--no-secrets] [--no-history]
goodseye source scan ./repo --sca
```

Profil scan: `recon-fast`, `network-top1000`, `web-full`, `bugbounty-default`, `api-full`, dan `nik-scan` (offline).

Env terkait: `GOODSEYE_HOME` (direktori data), `GOODSEYE_WORDLISTS` (direktori wordlist tambahan), `GOODSEYE_PYTHON` (launcher bash), `GOODSEYE_COLOR` (`always`/`never`), `GOODSEYE_NO_SHELL=1`, `GH_TOKEN`/`GITHUB_TOKEN` (fallback token GitHub), `GOODSEYE_PASSWORD` (password `init`/`reset-password` non-interaktif).

---

## Analisis NIK Offline — dan batasannya

Modul `goodseye/modules/osint/nik.py` menganalisis **struktur NIK** secara **offline** — tanpa permintaan jaringan apa pun:

- validasi panjang 16 digit dan format;
- jenis kelamin (tanggal lahir + 40 untuk perempuan), tanggal lahir, dan usia (opsional dengan `reference_date`);
- kode wilayah Kemendagri: provinsi, kabupaten/kota, kecamatan (dataset lokal `goodseye/data/wilayah.json`: 38 provinsi · 514 kabupaten/kota · 7.285 kecamatan);
- nomor urut dan aturan tahun lahir;
- ringkasan batch: total, valid, tidak valid, duplikat, sebaran gender, sebaran provinsi.

### Batasan penting: NIK → nama

**Lookup nama pemilik NIK secara online dan lawful TIDAK tersedia** di Goods Eye — tidak ada API publik resmi yang dapat diakses untuk menerjemahkan NIK menjadi nama; sumber yang bisa melakukannya hanyalah Dukcapil (akses terbatas/berizin) atau layanan berbasis data bocor. Goods Eye tidak menghubungi layanan semacam itu.

Kolom **nama** pada modul ini semata-mata **label yang Anda masukkan sendiri** (misalnya dari catatan internal atau berkas yang Anda miliki). Nama tersebut tidak diverifikasi, tidak dicocokkan, dan tidak diambil dari NIK. Ini dinyatakan eksplisit di field `name_source` (`"input"` bila Anda mengisi nama, atau `null` bila tidak), objek `disclaimer`, output CLI/JSON, serta laporan. NIK tanpa nama tetap dianalisis strukturnya; tidak ada pencarian nama yang dilakukan.

Gunakan hanya NIK yang Anda miliki dasar hukumnya untuk diproses (mis. data milik sendiri, data uji sintetis, atau data yang Anda kuasai secara sah). Modul ini membantu validasi dan pemetaan wilayah, bukan pencarian identitas.

### Format input

Satu entri per baris, maksimal **5.000** entri per batch:

```text
3201011505900001,Budi Santoso
3201015508900002,Siti Aminah
3201010101900003
```

Bentuk yang didukung: `NIK,Nama`, `Nama,NIK`, `NIK;Nama`, dan `NIK` saja. Header CSV dan BOM (`\ufeff`) dilewati otomatis. Nama adalah label pengguna (lihat batasan di atas).

### CLI & CLI interaktif

```bash
# satu NIK dengan label nama (bukan hasil lookup)
goodseye nik scan --nik 3201011505900001 --name "Budi Santoso"

# banyak entri / campur posisional dan opsi
goodseye nik scan "3201011505900001,Budi Santoso" "3201015508900002,Siti Aminah"

# impor berkas CSV/TXT
goodseye nik scan --file data-nik.csv --json --out hasil-nik.json
goodseye nik scan --file data-nik.csv --csv --out hasil-nik.csv

# pencarian kode wilayah (provinsi / kabupaten-kota / kecamatan)
goodseye nik regions -q "Cibinong" --json
```

Di CLI interaktif: menu **3** (NIK Analyzer) atau menu **1 → 4**. Alias `goodseye osint nik scan ...` dan `goodseye osint nik regions ...` tersedia. Contoh NIK di atas adalah data contoh; NIK `3201011505900001` terurai sebagai laki-laki lahir 15-05-1990, Jawa Barat / Kabupaten Bogor / Cibinong.

### Bentuk hasil JSON (`--json`)

```json
{
  "total": 3, "valid": 3, "invalid": 0, "duplicates": 0,
  "gender": {"Laki-laki": 2, "Perempuan": 1},
  "by_province": {"Jawa Barat": 3},
  "results": [
    {
      "nik": "3201011505900001", "name": "Budi Santoso", "name_source": "input",
      "valid": true, "errors": [], "warnings": [],
      "gender": "Laki-laki", "birth_date": "1990-05-15", "age": 36,
      "province": {"code": "32", "name": "Jawa Barat"},
      "regency": {"code": "3201", "name": "Kabupaten Bogor"},
      "district": {"code": "320101", "name": "Cibinong"},
      "serial": "0001", "birth_year_rule": "19yy"
    }
  ],
  "disclaimer": "Nama pemilik NIK tidak dapat diverifikasi dari sumber publik. Data yang ditampilkan berasal dari struktur NIK (kode wilayah Kemendagri, tanggal lahir, jenis kelamin) dan label nama yang Anda masukkan sendiri."
}
```

Entri tidak valid tetap dikembalikan dengan `valid: false` dan daftar `errors`. Untuk NIK tanpa nama, `name` berupa string kosong dan `name_source` bernilai `null`; bila nama diisi pengguna, `name_source` bernilai `"input"`. Usia dihitung terhadap tanggal hari ini sehingga angkanya dapat berbeda tergantung tahun berjalan.

---

## .gitignore untuk publikasi GitHub

`.gitignore` di repo ini ditulis khusus untuk struktur Goods Eye, bukan template generik:

- **Runtime & data lokal**: `.goodseye/`, `goodseye-home/`, `*.sqlite*`, `*.db*`, `/key` (master key enkripsi), `/config.json` runtime, `/reports/`, `/exports/`, `/loot/`, `/logs/`, `/data/`, `*.har`, `*.pcap*`.
- **Ekspor sensitif di root**: `/*nik*.csv`, `/*nik*.json`, `/*hasil*.csv`, `/*findings*.json`, `/*report*.html`, dll.
- **Secret & kredensial**: `.env` / `.env.*` (kecuali `.env.example`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `id_rsa*`, `id_ed25519*`, `.ssh/`, `.gnupg/`, `.aws/`, `.docker/`, `.netrc`, `.npmrc`, `.pypirc`, `credentials.json`, `client_secret*.json`, `service-account*.json`.
- **Lingkungan build**: `.venv/`, `venv/`, `__pycache__/`, `*.egg-info/`, `.pytest_cache/`, `build/`, `dist/`, `.coverage`, `htmlcov/`.
- **Lokal mesin**: `docker-compose.override.yml`, `.env.docker`, `.vscode/`, `.idea/`, `.DS_Store`, `Thumbs.db`, `*.swp`, `*.bak`.

Yang **tidak** diabaikan (memang bagian source): `goodseye/data/` (`ports.json`, `wilayah.json`, wordlists), `wordlists/` (termasuk `passwords.txt` dan `jwt-secrets.txt` yang merupakan wordlist publik repo), `goodseye/plugins/templates/`, `tests/`, `scripts/`, `README.md`, `docs.md`.

Sebelum `git add`:

```bash
git status --short --ignored
git check-ignore -v .goodseye/db.sqlite .env server.key reports/x.html
```

---

## Pengujian

Suite pytest dirancang berjalan **tanpa jaringan** (transport HTTP/OOB/OSV dimock) dan memakai `GOODSEYE_HOME` sementara per tes.

```bash
pip install -e ".[dev]"    # pytest + dependency backend web lama untuk test_web_api.py
pytest
```

Karena backend web lama masih dipertahankan, `tests/test_web_api.py`, `tests/test_nik.py`, dan `tests/conftest.py` membutuhkan FastAPI/httpx TestClient; itulah alasan extra `[dev]` dan `[web]` masih ada. CLI dan shell interaktif tidak membutuhkan dependency tersebut.

Cakupan tes yang ada mencakup auth/sesi/2FA/CSRF, kripto & redaksi, scope guard, NIK offline, template/matcher/DSL/store/impor, snapshot & diff, SAST + secret scanning + SCA (OSV dimock), mesin scan & job manager, recon/OSINT/network/webscan/vuln/JWT (MockTransport), OOB, kanal notifikasi, monitor & scheduler, encoder/hash/payload/login tester, serta API web lama. Tes otomatis khusus untuk `goodseye/shell.py`, `goodseye/theme.py`, dan launcher `goodseye.sh` belum ditambahkan.

### Tanpa memasang apa pun di laptop (Docker)

```bash
docker run --rm -v "$PWD":/src -w /src python:3.11-slim \
  bash -lc 'python -m pip install -q -e ".[dev]" && python -m pytest'
```

Di WSL/Linux yang sudah punya Python 3.11+:

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -U pip wheel && pip install -e ".[dev]"
pytest
```

---

## Kredit

**Goods Eye** · Developed by Geng.
