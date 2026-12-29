# Goods Eye — Dokumentasi Penggunaan & OPSEC

**Goods Eye** · _Developed by Geng_  
Dokumen ini menjelaskan cara memasang, menjalankan, dan memakai Goods Eye v2 sebagai toolkit **CLI + bash** di Termux (Android), Linux, macOS, WSL, Windows, dan Docker/VPS, termasuk panduan operasional agar aktivitas tidak mudah terlacak/terdeteksi.

> Catatan: `Plan.md` adalah dokumen desain awal v2 (arsip). Antarmuka utama yang berlaku sekarang adalah **CLI interaktif + perintah CLI langsung**; dashboard web/PWA sudah dipensiunkan.

---

## Daftar Isi

1. [Ringkasan](#1-ringkasan)
2. [Kebutuhan Sistem](#2-kebutuhan-sistem)
3. [Instalasi](#3-instalasi)
4. [Menjalankan CLI & Banner](#4-menjalankan-cli--banner)
5. [Akun, Password & 2FA](#5-akun-password--2fa)
6. [Scope & Rate Limit](#6-scope--rate-limit)
7. [Panduan Modul](#7-panduan-modul)
8. [Konfigurasi & Lokasi Data](#8-konfigurasi--lokasi-data)
9. [OPSEC: Agar Tidak Mudah Terlacak/Terdeteksi](#9-opsec-agar-tidak-mudah-terlacaklerdeteksi)
10. [Checklist Pra-Scan](#10-checklist-pra-scan)
11. [Troubleshooting](#11-troubleshooting)
12. [Keamanan Data & Publikasi GitHub](#12-keamanan-data--publikasi-github)

---

## 1. Ringkasan

Goods Eye punya dua cara pakai yang berbagi database, scope, dan engine yang sama:

- **CLI interaktif** (`bash goodseye.sh` atau `goodseye`) — banner ASCII neon hijau bersayap, menu bernomor 1–15 yang ramah layar HP, dan prompt yang menerima perintah CLI langsung.
- **Perintah CLI langsung** (`goodseye scan ...`, `goodseye nik ...`) — untuk scripting, cron, dan otomasi.

Semua eksekusi tunduk pada:

- **Scope allowlist** per engagement (deny by default).
- **Rate limit & concurrency** yang bisa diatur.
- **Penyimpanan temuan di SQLite** (`~/.goodseye/db.sqlite`) dan enkripsi secret at-rest.

---

## 2. Kebutuhan Sistem

| Komponen | Minimum                      | Rekomendasi                     |
| -------- | ---------------------------- | ------------------------------- |
| Python   | 3.11+                        | 3.12                            |
| RAM      | 1 GB (HP)                    | 2 GB+                           |
| Storage  | 300 MB                       | 1 GB+ (reports, wordlists, log) |
| Android  | 8+                           | 10+ dengan Termux versi terbaru |
| Laptop   | Windows 10/11, Linux, macOS  | Linux VM untuk isolasi          |
| Terminal | 78+ kolom untuk banner penuh | Termux/Linux/macOS/WSL/Git Bash |

Dependency inti CLI (lihat `requirements.txt` / `requirements-termux.txt`):

- `httpx`, `dnspython`, `beautifulsoup4`, `PyYAML`, `argon2-cffi`, `cryptography`, `phonenumbers`.

Dependency opsional:

- `dev` (`pip install -e ".[dev]"`) — `pytest` + FastAPI/uvicorn/websockets/python-multipart untuk menjalankan test backend web lama.
- `web` (`pip install -e ".[web]"`) — hanya bila mengembangkan backend web lama; tidak dipakai CLI.

---

## 3. Instalasi

### 3.1 Cara cepat — bash launcher (Termux / Linux / macOS / WSL / Git Bash)

Dari root repo:

```bash
bash goodseye.sh --setup
```

Perintah ini:

1. mencari Python 3.11+ (`python3`/`python`),
2. membuat `.venv` di repo,
3. memasang dependency (`requirements-termux.txt` bila terdeteksi Termux, selain itu `requirements.txt`),
4. memasang Goods Eye secara editable (`pip install -e . --no-deps`),
5. membuka CLI interaktif.

Setelah itu cukup:

```bash
bash goodseye.sh              # CLI interaktif
bash goodseye.sh --version
bash goodseye.sh scan https://example.com --profile web-full --scope example.com
```

`goodseye.sh` mendeteksi interpreter dengan urutan: `GOODSEYE_PYTHON` (bila diset) → `.venv/bin/python` → (di Git Bash/MINGW) `.venv/Scripts/python.exe` → `python3` → `python` → fallback `.venv/Scripts/python.exe`. Jika dependency belum lengkap, launcher menampilkan modul yang hilang dan menyarankan `bash goodseye.sh --setup`. Untuk memaksa interpreter:

```bash
GOODSEYE_PYTHON=/path/ke/python bash goodseye.sh
```

### 3.2 Android (Termux)

1. Install **Termux** dari F-Droid atau GitHub (hindari versi Play Store yang usang).
2. Jalankan setup otomatis dari root repo:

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

`requirements-termux.txt` hanya berisi dependency inti CLI — tanpa FastAPI/uvicorn/websockets — sehingga lebih ringan dan tidak memicu kompilasi `uvloop`/`httptools` yang sering gagal di Android.

Jika `argon2-cffi` atau `cryptography` gagal dikompilasi:

```bash
pkg search cryptography
pkg search argon2
```

Pasang paket Termux yang cocok, lalu ulangi `python -m pip install -e . --no-deps` (atau `bash goodseye.sh --setup`).

### 3.3 Laptop — Windows / Linux / macOS

**Windows (PowerShell):**

```powershell
git clone <URL_REPO_GOODS_EYE> C:\project\Goods-Eye
cd C:\project\Goods-Eye
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip wheel
pip install -r requirements.txt
pip install -e .
goodseye
```

**Linux / macOS / WSL:**

```bash
git clone <URL_REPO_GOODS_EYE> ~/Goods-Eye
cd ~/Goods-Eye
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip wheel
pip install -r requirements.txt
pip install -e .
goodseye
```

**Git Bash (Windows):** setelah venv dibuat dari PowerShell, jalankan `bash goodseye.sh`; launcher akan memakai `.venv/Scripts/python.exe`.

### 3.4 VPS / Docker (opsional, direkomendasikan untuk OPSEC)

Image Docker kini CLI-first: entrypoint `goodseye`, tanpa port web, data di volume `/data` (`GOODSEYE_HOME=/data`).

```bash
# di VPS
git clone <URL_REPO_GOODS_EYE> ~/Goods-Eye
cd ~/Goods-Eye
docker compose build

docker compose run --rm goodseye                 # CLI interaktif (perlu -it; compose sudah stdin_open+tty)
docker compose run --rm goodseye --version
docker compose run --rm goodseye scan https://example.com --profile web-full --scope example.com
```

Untuk akses dari HP ke VPS, gunakan SSH (disarankan lewat Tailscale/WireGuard):

```bash
ssh user@vps
cd ~/Goods-Eye && docker compose run --rm goodseye
```

Atau pasang langsung di VPS seperti Linux (bagian 3.3) dan jalankan `goodseye` di dalam `tmux`/`screen`.

Untuk monitoring terjadwal, panggil dari cron host:

```cron
0 */6 * * * cd /home/user/Goods-Eye && docker compose run --rm goodseye monitor run-due >> /home/user/goodseye-monitor.log 2>&1
```

(Folder `logs/` di root repo sudah diabaikan `.gitignore`; atau arahkan log ke luar repo.)

---

## 4. Menjalankan CLI & Banner

### 4.1 Banner & mode warna

Saat CLI dijalankan di terminal TTY, Goods Eye menampilkan banner ASCII:

- ASCII art wordmark + sayap kiri-kanan berwarna **hijau neon** (`\033[1;32m`).
- Teks di bawah banner (`Goods Eye v2.0.0 · Developed by Geng` dan subjudul) berwarna **putih** (`\033[1;37m`).
- Tiga ukuran otomatis mengikuti lebar terminal: 78 kolom (penuh), 69 kolom (ringkas), 33 kolom (mini untuk HP).
- Warna dimatikan otomatis jika output bukan TTY, `NO_COLOR` diset, atau `TERM=dumb`. Paksa dengan `GOODSEYE_COLOR=always` atau `GOODSEYE_COLOR=never`.

Banner tidak dipakai saat perintah dijalankan non-interaktif (mis. `goodseye scan ... --json` untuk scripting) agar output bersih.

### 4.2 Inisialisasi & membuka CLI interaktif

```bash
bash goodseye.sh
# atau: goodseye
# atau: goodseye shell
```

Tanpa argumen di TTY, CLI interaktif langsung terbuka:

- Header: banner, lokasi data (`~/.goodseye`), status user admin, statistik scan/temuan/scope.
- Menu utama bernomor 1–15 (lihat tabel di README).
- Prompt `goodseye ❯` menerima nomor menu **atau** perintah CLI langsung tanpa awalan `goodseye` (mis. `scan example.com --profile recon-fast --scope example.com`).
- Perintah prompt: `m`/`menu` (menu utama), `help`/`?` (bantuan CLI), `banner` (cetak ulang banner), `clear`/`cls` (bersihkan layar), `0`/`q`/`quit`/`exit` (keluar).
- Di submenu: `0`/`b`/`back` kembali ke menu utama; `q` juga kembali ke menu utama.

Non-interaktif (piped/cron): tanpa argumen, Goods Eye hanya menampilkan banner + `--help`. Set `GOODSEYE_NO_SHELL=1` untuk memaksa perilaku itu di TTY.

### 4.3 Termux: menjaga proses tetap hidup

```bash
termux-wake-lock
tmux new -s goodseye
bash goodseye.sh
# detach: Ctrl+B lalu D
# kembali: tmux attach -t goodseye
```

### 4.4 Contoh alur pertama

```bash
bash goodseye.sh --setup      # sekali: siapkan .venv + dependency
bash goodseye.sh              # buka CLI interaktif
```

Di dalam shell:

1. Pilih menu **4** → tambah scope (`--engagement demo --target example.com --type domain`).
2. Pilih menu **1** → scan target dengan profil (mis. `web-full`) dan engagement `demo`.
3. Pilih menu **5** → lihat temuan & aset; menu **6** → buat laporan HTML/JSON/MD atau diff.
4. Menu **13** → atur default scan, OOB, dan integrasi API key.
5. Menu **9 → 8** → tambah kanal notifikasi Telegram/Discord/Slack/Webhook/SMTP.

---

## 5. Akun, Password & 2FA

CLI lokal **tidak mewajibkan login**. Akun admin tetap tersedia untuk kompatibilitas, 2FA, dan penggunaan lanjutan.

### Inisialisasi

```bash
goodseye init
# atau di dalam CLI interaktif: menu 15 -> 2
```

- Membuat user admin (default `geng`) dengan password minimal 12 karakter (Argon2id).
- 2FA TOTP + recovery code ditawarkan secara opsional saat inisialisasi pertama; secret ditampilkan untuk dimasukkan manual ke aplikasi authenticator.
- Jika password tidak diberikan lewat `--password`/`GOODSEYE_PASSWORD`, Goods Eye meminta input tanpa echo (getpass).

### Lupa / reset password

Reset hanya bisa dilakukan dari mesin yang memiliki akses ke `~/.goodseye` (tidak ada reset via email):

```bash
goodseye reset-password [--username geng] [--disable-2fa]
# atau menu 15 -> 3
```

- Password baru diminta interaktif (atau lewat env `GOODSEYE_PASSWORD`).
- Semua sesi web lama milik user tersebut di-revoke.
- `--disable-2fa` juga menonaktifkan TOTP dan menghapus recovery code.

Cek status akun & data: menu **15 → 1**.

---

## 6. Scope & Rate Limit

Sebelum scan, definisikan scope per engagement:

```bash
goodseye scope add --engagement acme --target acme.com --type domain
goodseye scope add --engagement acme --target "*.acme.com" --type wildcard
goodseye scope add --engagement acme --target 203.0.113.0/24 --type cidr
goodseye scope list --engagement acme
goodseye scope remove <id>
```

Atau lewat menu **4** (Scope & Engagement). Saat scan, gunakan `--engagement acme` (memakai aturan scope engagement) atau `--scope <target>` (scope tambahan untuk scan tersebut).

Aturan penting:

- Engine menolak target di luar allowlist (deny by default); scan tanpa `--scope` maupun `--engagement` ditolak.
- Wildcard `*.acme.com` tidak otomatis mencakup domain lain atau apex `acme.com`; tambahkan aturan terpisah bila perlu.
- Subdomain takeover check hanya untuk aset dalam scope.
- Atur **concurrency** (default 5), **delay** (default 0.5 detik), **jitter**, **timeout**, **retries**, dan **max_requests** lewat:
  - menu **13 → 2** (default scan, tersimpan di `~/.goodseye/config.json`), atau
  - flag per scan: `--concurrency`, `--delay`, `--jitter`, `--timeout`, `--retries`, `--max-requests`, `--ports`, `--opt KEY=VALUE`.
- Saat menerima `429`, `403`, atau `503`, engine melakukan backoff dan retry.
- `scan.proxy` hanya berlaku untuk request HTTP library; koneksi TCP mentah (port scan) dan DNS tidak melewati proxy HTTP — gunakan VPN/exit node untuk cakupan penuh.

---

## 7. Panduan Modul

### 7.1 Recon

```bash
goodseye recon acme.com --scope acme.com
# atau: goodseye scan acme.com --profile recon-fast --scope acme.com
```

Menghasilkan: DNS records, WHOIS/RDAP, subdomain (CT logs + brute force + wildcard detection), kandidat takeover, URL dari Wayback/robots/sitemap, dan fingerprint awal. Flags opsional mengikuti opsi scan umum (`--json`, `--delay`, `--concurrency`, dll).

### 7.2 OSINT

**Email & breach:**

```bash
goodseye osint email --domain acme.com --breach
goodseye osint email --domain acme.com --names "budi,siti" --gravatar
```

Sumber breach berbayar/ber-API hanya jalan jika API key diisi di **menu 13 → 4** (Integrasi API key, terenkripsi); tanpa key, hanya sumber gratis yang dipakai. `--smtp-probe` bersifat opt-in.

**GitHub / secret scanning:**

```bash
export GH_TOKEN="ghp_xxx"          # atau isi di menu 13 -> 4 (lebih aman)
goodseye osint github --org acme --token "$GH_TOKEN"
goodseye osint github --repo acme/webapp
```

Hasil mencakup tipe secret, nilai ter-mask, lokasi, entropy, dan confidence. Default mengambil file JS repo; matikan dengan `--no-scan-js`. `--code-query` (butuh token) untuk GitHub code search, `--verify` untuk uji liveness token secara read-only (opt-in).

**Cloud buckets:**

```bash
goodseye osint buckets --name acme --providers aws,gcs,azure,digitalocean,backblaze,r2
```

Provider yang valid: `aws`, `gcs`, `azure`, `digitalocean`, `backblaze`, `r2`. Default hanya pengecekan baca + permutasi nama; `--no-permute` / `--no-deep` untuk membatasi. Uji izin tulis non-destruktif hanya jika `--allow-write` diberikan eksplisit.

**Intel IP / username / phone:**

```bash
goodseye osint intel ip 203.0.113.10 [--deep]
goodseye osint intel username geng
goodseye osint intel phone +62812xxxx
```

`intel ip` memakai Shodan InternetDB gratis bila API key berbayar tidak tersedia (API key diatur di menu 13 → 4).

### 7.3 Network

```bash
goodseye scan 203.0.113.10 --profile network-top1000 --scope 203.0.113.10
goodseye scan 203.0.113.10 --profile network-top1000 --scope 203.0.113.10 --ports 22,80,443,1-1024
```

Mencakup TCP connect scan, banner grabbing, TLS info, dan exposure checks read-only (Docker API, Kubernetes, Jenkins, Redis, Mongo, Elasticsearch, FTP anonymous, dsb.). Termux non-root hanya mendukung TCP connect scan.

### 7.4 Web Enumeration & API/GraphQL

```bash
goodseye scan https://app.acme.com --profile web-full --scope acme.com
goodseye scan https://api.acme.com --profile api-full --scope acme.com --auth-profile userA
```

`web-full`: fingerprint stack, crawl, content discovery sesuai teknologi, vhost, analisis JS/source map, GraphQL, template YAML, vuln pasif + aktif non-destruktif, dan pemeriksaan spesifik bahasa.

`api-full`: OpenAPI/Swagger (auto-deteksi), GraphQL introspection + fuzz ringan, hidden parameter, content-type switching, JS endpoint, template API, active checks non-destruktif. `--opt KEY=VALUE` meneruskan opsi engine tambahan.

`bugbounty-default` (profil default) menjalankan pipeline lengkap: recon → network → web enumeration → API/GraphQL → template → vuln aktif + blind OOB → language checks → JWT.

### 7.5 Auth Profile (session, cookie, bearer)

Atur lewat menu **10** atau CLI:

```bash
goodseye auth-profile add userA --bearer "<TOKEN>"
goodseye auth-profile add admin --cookie "session=..."
goodseye auth-profile add apikey --api-key "<KEY>" --header-name X-API-Key
goodseye auth-profile add basic --basic "user:pass"
goodseye auth-profile list
goodseye auth-profile remove userA
```

Tipe yang didukung: Bearer, API key (header/query), Basic, Cookie, custom header, Form login (auto-capture/refresh), OAuth2 client credentials. Secret dienkripsi at-rest dan dimasking di daftar/log/laporan.

Gunakan `--auth-profile <nama>` saat scan. Di CLI interaktif, menu 10 meminta token/password lewat input tanpa echo (`getpass`) sehingga tidak muncul di daftar proses.

> Hindari menaruh token langsung di argumen CLI pada perangkat bersama karena bisa terlihat di daftar proses (`ps`). Gunakan menu interaktif atau environment variable.

### 7.6 OOB (Interactsh / Callback)

Tujuan: mendeteksi Blind SSRF, Blind XSS, Blind Command Injection, Blind SQLi, XXE OOB, JNDI/Log4Shell, dan SSTI OOB.

Konfigurasi provider lewat menu **13 → 3** (OOB):

1. `interactsh_public` — Interactsh public server (default, tanpa inbound port).
2. `interactsh_self` — Self-hosted Interactsh (isi `self_hosted_url`).
3. `webhook` — Custom webhook/callback (isi `callback_base_url`).

Status dan interaksi lewat menu **8** atau CLI:

```bash
goodseye oob status
goodseye oob sessions [--active]
goodseye oob interactions [--session <id>]
goodseye oob test
goodseye oob close <id>
```

Probe OOB otomatis dipakai modul vuln aktif dan template bertipe `oob` (mis. profil `bugbounty-default` dengan `blind: true`). `--no-blind` mematikan blind OOB untuk scan tertentu.

### 7.7 Template YAML

Template bawaan ada di `goodseye/plugins/templates/`; template user di `~/.goodseye/templates/`.

```bash
goodseye templates list [--tags php] [--severity high]
goodseye templates validate ./my-check.yaml
goodseye templates import ./my-check.yaml
goodseye templates enable <template_id>
goodseye templates disable <template_id>
```

Atau menu **7**. Struktur minimal:

```yaml
id: contoh-check
info:
  name: Contoh Check
  author: geng
  severity: medium
  tags: [php, misconfig]
requests:
  - method: GET
    path:
      - "{{BaseURL}}/contoh"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex: ["(?i)contoh"]
```

Template tidak boleh menjalankan kode/shell. Template dengan `intrusive: true` butuh opt-in `--allow-intrusive` saat scan.

### 7.8 Source Review (SAST-lite) + SCA Multi-Bahasa

Mendukung PHP, JavaScript, TypeScript, Go, Python.

```bash
goodseye code scan ./repo --lang auto
goodseye code scan ./repo --lang python --no-sca --no-history
goodseye source scan ./repo --sca
```

Atau menu **2**. Opsi: `--no-sca` (matikan query OSV.dev, untuk mode offline), `--no-secrets`, `--no-history`, `--exclude <dir,dir>`, `--max-files N`, `--json`, `--out file.json`.

- `code scan` mencari pola berbahaya (mis. `eval`, `exec`, `include` dengan input user, `pickle.loads`, `innerHTML`, `os/exec`, SQL concat) dan secret (termasuk riwayat git).
- `--sca` membaca manifest/lockfile (`composer.json`, `package.json`, `package-lock.json`, `go.mod`, `requirements.txt`, `pyproject.toml`, `poetry.lock`, dll) lalu query OSV.dev untuk CVE dependency.

### 7.9 Diff & Monitoring

```bash
goodseye diff --engagement acme --from 12 --to 15 [--format html|json|md]
goodseye monitor add --engagement acme --interval 24h --notify telegram --notify-severity medium
goodseye monitor list
goodseye monitor enable <id> | disable <id> | remove <id>
goodseye monitor run <id>
goodseye monitor run-due        # untuk cron / systemd timer / Termux job
goodseye monitor alerts         # daftar kanal notifikasi (masked)
```

Atau menu **6** (diff) dan menu **9** (monitoring).

Diff menandai:

- subdomain baru/hilang,
- port baru/tertutup,
- perubahan status HTTP (mis. 403 → 200), title, length, hash,
- URL/endpoint/JS/parameter baru,
- perubahan TLS cert, bucket publik baru, secret baru.

**Kanal notifikasi** diatur di menu **9 → 8** (pengganti Settings → Notifications web): Telegram (`bot_token`, `chat_id`), Discord/Slack (`webhook_url`), Webhook generik (`url`, opsional `secret` yang dikirim sebagai header `X-GoodsEye-Secret`), SMTP (`host`, `port`, `username`, `password`, `from`, `to`, `tls`). Secret kanal disimpan terenkripsi dan ditampilkan ter-mask. Opsi `--notify` pada `monitor add` menerima id/nama/tipe kanal; kosongkan untuk mengirim ke semua kanal aktif (yang lolos ambang `--notify-severity`).

Penjadwalan otomatis bukan proses daemon di dalam Goods Eye — panggil `goodseye monitor run-due` dari cron/systemd timer/Termux job.

### 7.10 Reporting

```bash
goodseye report <scan_id> --format html
goodseye report <scan_id> --format json
goodseye report <scan_id> --format md --stdout
goodseye report <scan_id> --format html --no-assets --no-diff --out-dir ./reports
```

Atau menu **6 → 1**. Laporan HTML self-contained dengan branding Goods Eye / Developed by Geng. Secret dan token di-redact otomatis. Default report tersimpan di `~/.goodseye/reports/`.

### 7.11 Utilitas (offline, menu 12)

- Encode / decode: Base64, Base64URL, URL, hex, HTML entity, ROT13, binary (encode-all / decode-all).
- JWT inspect (decode header/payload tanpa verifikasi).
- Hash semua algoritma yang didukung + identifikasi kemungkinan algoritma dari panjang/pola.
- HMAC (md5/sha1/sha256/sha384/sha512).
- Payload cheatsheet per kategori dengan filter kata kunci.
- Dork query generator (domain/email/org/username).

### 7.12 NIK Offline — dan batasannya

Modul NIK **sepenuhnya offline**: tidak ada lookup nama pemilik NIK, tidak ada request jaringan. Nama hanyalah label dari input pengguna (`name_source: "input"` atau `null`). Detail lengkap, format input, dan contoh JSON ada di README.

```bash
goodseye nik scan --nik 3201011505900001 --name "Budi Santoso"
goodseye nik scan --file data-nik.csv --json --out hasil-nik.json
goodseye nik regions -q "Cibinong"
```

Atau menu **3** / **1 → 4**. Gunakan hanya NIK yang Anda miliki dasar hukumnya untuk diproses.

---

## 8. Konfigurasi & Lokasi Data

Runtime data berada di `~/.goodseye/` (atau `GOODSEYE_HOME`):

| Path          | Isi                                                                                                                                |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `db.sqlite`   | user, session (web lama), scan, findings, assets, snapshot, diff, monitors, notification_channels, auth profiles, audit (web lama) |
| `config.json` | konfigurasi non-rahasia (default scan, oob default)                                                                                |
| `key`         | master key enkripsi secret (jangan dibagikan)                                                                                      |
| `reports/`    | laporan HTML/JSON/Markdown                                                                                                         |
| `logs/`       | log aplikasi                                                                                                                       |
| `templates/`  | template YAML user                                                                                                                 |

Pengaturan dari CLI:

- **Menu 13 → 1**: tampilkan konfigurasi scan, OOB, status integrasi (masked), data dir.
- **Menu 13 → 2**: ubah default scan (`concurrency`, `delay`, `jitter`, `timeout`, `retries`, `max_requests`, `max_pages`, `max_depth`, `port_timeout`, `port_concurrency`, `proxy`, `user_agent`, `verify_tls`).
- **Menu 13 → 3**: konfigurasi OOB (`interactsh_public` / `interactsh_self` / `webhook`, server, URL, TTL).
- **Menu 13 → 4**: integrasi API key (GitHub, Shodan, HIBP, Censys, VirusTotal, AbuseIPDB, GreyNoise, IPinfo, Dehashed, LeakCheck) — disimpan terenkripsi; kosongkan nilai untuk menghapus.

**Backup:** salin folder `~/.goodseye/` secara terenkripsi. Jangan pernah commit `key`, `db.sqlite`, `config.json`, atau `.goodseye/` ke Git — `.gitignore` repo sudah mengabaikannya.

---

## 9. OPSEC: Agar Tidak Mudah Terlacak/Terdeteksi

Bagian ini membahas dua hal berbeda:

- **Terlacak (tracking/correlation):** target/WAF/CDN, ISP, operator seluler, atau penyedia layanan bisa menghubungkan scan dengan IP, perangkat, akun, atau identitas kamu.
- **Terdeteksi (detection):** WAF/IDS/target melihat pola request yang mencurigakan (header tool, rate tinggi, payload khas scanner).

Tidak ada konfigurasi yang menjamin anonimitas absolut. Target tetap bisa mencatat IP egress, header, TLS fingerprint, dan pola waktu. Tujuannya adalah mengurangi korelasi dan menjaga profil traffic tetap wajar.

### 9.1 Arsitektur Jaringan yang Disarankan

```
[HP: Termux + SSH/Tailscale] ──► [VPS: Goods Eye CLI di Docker/tmux] ──► [Egress VPS/VPN] ──► target
                                              │
                                              └── OOB ──► [Interactsh / self-hosted callback]

[HP: Termux lokal] ──(VPN/exit node)──► target        (egress = IP VPN, bukan IP HP)
```

Dua opsi utama:

1. **Jalankan Goods Eye di VPS (paling bersih):** scan berangkat dari IP VPS; HP hanya menjadi terminal lewat SSH/Tailscale. IP rumah/seluler tidak terlihat target. Untuk Docker: `ssh vps 'cd ~/Goods-Eye && docker compose run --rm -T goodseye scan ...'` atau buka shell interaktif via SSH.
2. **Jalankan langsung di HP Termux:** scan berangkat dari IP HP kecuali diarahkan lewat proxy/VPN/exit node. Tailscale/SSH hanya mengamankan akses ke VPS, **bukan** menyembunyikan egress scan.

Jika ingin tetap memakai Termux di HP tetapi egress lewat VPS:

- Aktifkan **Tailscale exit node** di VPS dan pilih exit node tersebut di aplikasi Tailscale Android; atau
- Gunakan VPN penuh di perangkat; atau
- Isi proxy HTTP/SOCKS5 untuk request HTTP di menu 13 → 2, dan gunakan skema `socks5h://` agar DNS juga di-resolve di sisi proxy/VPS. Ingat: proxy HTTP tidak mencakup port scan TCP mentah atau query DNS langsung — untuk itu tetap butuh VPN/exit node.

### 9.2 Di HP (Android + Termux)

- **Pisahkan perangkat/profil kerja:** gunakan work profile (mis. Shelter) atau perangkat khusus untuk aktivitas security. Hindari mencampur akun pribadi dan akun kerja.
- **VPN selalu aktif dengan kill switch:** aktifkan _Always-on VPN_ dan _Block connections without VPN_ di pengaturan Android.
- **Private DNS:** set ke DoH/DoT (mis. `dns.google` atau `cloudflare-dns.com`) untuk mengurangi kebocoran DNS lokal. Tetap cek apakah VPN menangani DNS.
- **Jaringan seluler tetap membawa IP SIM:** berpindah dari Wi-Fi ke seluler tidak membuat anonim. VPN/exit node tetap diperlukan.
- **Kurangi jejak lokal di Termux:**
  ```bash
  export HISTFILE=/dev/null
  set +o history
  ```
  Hal ini mencegah perintah sensitif tersimpan di riwayat shell. Bersihkan riwayat yang sudah ada dengan `history -c` pada sesi terkait.
- **Jangan menaruh token di argumen CLI** saat memungkinkan — perintah bisa terlihat di daftar proses. Di CLI interaktif, isi token lewat prompt tanpa echo (menu 10 Auth Profiles, menu 13 → 4 Integrasi, menu 9 → 8 Kanal Notifikasi) agar tersimpan terenkripsi.
- **Amankan folder data:**
  ```bash
  chmod 700 ~/.goodseye
  chmod 600 ~/.goodseye/key ~/.goodseye/db.sqlite ~/.goodseye/config.json
  ```
- **Jangan root perangkat** jika tidak perlu. Root menambah permukaan serangan dan memudahkan aplikasi lain membaca data.
- **Kunci layar + enkripsi perangkat** wajib aktif. Nonaktifkan sinkronisasi akun pada profil kerja jika memungkinkan.
- **Hati-hati screenshot:** banner/terminal mudah terlihat di recent apps; bersihkan layar (`clear` di shell) sebelum berpindah aplikasi bila menampilkan data sensitif.

### 9.3 Di Laptop

- **Gunakan VM khusus** (Ubuntu/Kali) dengan snapshot untuk menjalankan Goods Eye; host hanya dipakai sebagai terminal.
- **VPN di dalam VM dengan kill switch**; pastikan jika VPN putus, traffic tidak bocor lewat koneksi host.
- **Firewall kill switch (Linux/ufw):** izinkan keluar hanya lewat interface VPN (`tun0`) dan koneksi ke server VPN. Hati-hati, aturan yang salah bisa memutus koneksi; siapkan akses konsol fisik.
- **DNS leak test:** jalankan `dnsleaktest.com` atau `browserleaks.com/dns` setelah VPN aktif. Pastikan DNS tidak memakai resolver ISP lokal.
- **Pisahkan akun OS:** buat user OS khusus atau minimal profil terpisah tanpa sinkronisasi.
- **Full-disk encryption:** BitLocker/FileVault/LUKS; auto-lock; jangan menyimpan API key di file teks biasa atau `.env` yang ikut ter-commit.
- **Tor/Whonix:** bukan default yang disarankan untuk bug bounty scan karena exit node Tor sering diblokir CDN/WAF dan latensinya tinggi. Gunakan VPS/VPN untuk egress.

### 9.4 Terminal, SSH & Docker

- **Remote ke VPS hanya lewat SSH kunci (Ed25519) + Tailscale/WireGuard.** Jangan buka port Docker API atau port manajemen ke internet publik.
- Untuk Docker Compose, **tidak ada port yang perlu di-publish**; akses CLI lewat `docker compose run --rm goodseye` atau `docker exec -it` bila container berjalan.
- **Bersihkan riwayat shell** di VPS/laptop kerja untuk perintah yang memuat token atau target sensitif; atau matikan history untuk sesi tersebut.
- **Batasi siapa yang bisa `docker exec`/membaca volume `goodseye-data`:** siapa pun yang bisa membaca volume itu bisa membaca `key`, `db.sqlite`, dan secret terenkripsi.
- **Jangan menjalankan `docker compose up -d` tanpa alasan:** CLI tidak butuh daemon yang idle; jalankan perintah on-demand dan hentikan container bila tidak dipakai.
- Jika memakai cron monitoring di VPS, lindungi file crontab dan arahkan log ke file dengan izin `600` di luar repo.

### 9.5 API Key & Akun Layanan

- API key (Shodan, Censys, HIBP, GitHub, VirusTotal, dll) terikat ke akun dan tercatat di sisi penyedia. Anggap penggunaan API key dapat dikorelasikan ke pemilik akun.
- Gunakan email/alias khusus untuk pendaftaran layanan security, bukan akun pribadi utama.
- Batasi scope token GitHub (read-only seperlunya) dan rotasi berkala.
- Jangan memakai token GitHub pribadi untuk secret scanning; buat token terpisah.
- Simpan API key lewat **menu 13 → 4** agar terenkripsi; jangan hardcode di template YAML, script, atau source code.

### 9.6 Fingerprint HTTP & Kontrol Laju

- **Konsisten, bukan acak berlebihan:** pilih satu User-Agent realistis per auth profile/scan dan pertahankan selama sesi. Mengganti UA tiap request justru menonjol.
- **Hapus header khas tool** dan pastikan header lain konsisten (`Accept`, `Accept-Language`, `Referer` bila relevan).
- **Rate limit wajar:** concurrency 2–5, delay 0.5–2 detik dengan jitter; turunkan lebih rendah untuk target sensitif. Segmentasi scan bertahap lebih aman daripada burst besar.
- **Backoff saat diblokir:** jika muncul `429`, `403`, `503`, hentikan sementara dan naikkan delay. Jangan spam ulang.
- **TLS fingerprint:** default `httpx` punya fingerprint yang mudah dikenali. Perbedaan fingerprint TLS tetap bisa terlihat walau proxy/VPN dipakai.
- **Auth profile:** untuk area terautentikasi, gunakan session/token yang valid agar request mirip pengguna normal.
- **Template:** jalankan hanya template yang relevan dengan hasil fingerprint; biarkan `intrusive: false` kecuali benar-benar perlu.

### 9.7 OOB Callback

- Domain publik Interactsh bersama (mis. `oast.pro`) bisa diblokir target/WAF atau dikenali sebagai indikator scanner.
- Untuk engagement yang lebih sensitif, gunakan **self-hosted Interactsh** dengan domain dan IP VPS terpisah (menu 13 → 3).
- Setiap probe memakai token unik; jangan memakai URL callback yang sama berulang kali.
- Tutup session OOB yang sudah tidak dipakai (`goodseye oob close <id>`).

### 9.8 Hal yang Tidak Cukup untuk Anonimitas

- Mode incognito/private browsing — hanya menghapus cookie lokal, tidak menyembunyikan IP.
- Mengganti User-Agent saja — IP dan TLS fingerprint tetap terlihat.
- VPN gratis — IP bersama sering masuk daftar blokir, dan log/kebijakan datanya tidak jelas.
- Tor untuk scan — exit node sering diblokir target/CDN dan koneksi tidak stabil.
- Menghapus log lokal Goods Eye — log di sisi target/WAF/CDN tetap ada.
- Tailscale/SSH saja tanpa exit node/proxy untuk scan — egress tetap dari IP asli perangkat.
- Menyembunyikan riwayat shell saja — target tetap melihat IP egress dan pola request.

### 9.9 Isolasi Identitas Perangkat

- HP dan laptop yang dipakai untuk security work idealnya tidak login ke akun pribadi yang sama dengan perangkat utama; gunakan profil terpisah.
- Nonaktifkan advertising ID / personalisasi iklan pada perangkat kerja.
- Hindari mengunggah screenshot yang memuat IP VPS, token, atau nama akun ke publik.
- Simpan file engagement (scope, report, bukti) di folder terenkripsi terpisah.

---

## 10. Checklist Pra-Scan

- [ ] Target sudah masuk scope allowlist engagement (`goodseye scope list`).
- [ ] Egress sudah sesuai rencana (VPS/VPN/exit node); kill switch menyala.
- [ ] DNS leak test bersih; proxy memakai `socks5h://` bila relevan.
- [ ] Auth profile sudah dipilih (jika scan area terautentikasi) dan secret diisi lewat menu interaktif/env.
- [ ] Concurrency, delay, dan backoff sudah diatur (menu 13 → 2 atau flag scan).
- [ ] OOB provider sudah dites dan menerima callback (`goodseye oob test`).
- [ ] Kanal notifikasi monitor sudah dites (menu 9 → 8 → 5) bila memakai alert.
- [ ] VM / work profile / perangkat terpisah digunakan.
- [ ] Termux memakai `tmux` + `termux-wake-lock`; riwayat shell dinonaktifkan untuk perintah sensitif.
- [ ] Laporan diekspor ke lokasi aman dan token ter-redact; file sensitif tidak ikut ter-commit ke Git.

---

## 11. Troubleshooting

| Gejala                                                           | Penyebab umum                                               | Solusi                                                                                              |
| ---------------------------------------------------------------- | ----------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `goodseye.sh: dependency ... belum lengkap`                      | `.venv` belum dibuat / dependency belum terpasang           | `bash goodseye.sh --setup` atau `bash scripts/termux_setup.sh`                                      |
| `Python 3.11+ tidak ditemukan`                                   | Python lama/tidak ada di PATH                               | Pasang Python 3.11+; atau `GOODSEYE_PYTHON=/path/python bash goodseye.sh`                           |
| `pip install` gagal di Termux saat build `cryptography`/`argon2` | Tidak ada compiler/wheel                                    | `pkg install clang openssl libffi` atau paket Termux terkait, lalu ulang                            |
| Launcher memilih Python yang salah di WSL/Git Bash               | Ada `.venv` Windows/Linux yang tertukar                     | Set `GOODSEYE_PYTHON=python3` atau buat ulang `.venv` dengan `bash goodseye.sh --setup`             |
| Proses berhenti saat layar HP terkunci                           | Android membunuh proses                                     | `termux-wake-lock`, jalankan di `tmux`, kecualikan Termux dari optimasi baterai                     |
| Banner tidak berwarna                                            | Output bukan TTY / `NO_COLOR` / `TERM=dumb`                 | Jalankan di terminal interaktif; atau `GOODSEYE_COLOR=always bash goodseye.sh`                      |
| Banner terpotong di layar HP                                     | Terminal terlalu sempit                                     | Perlebar font/kecilkan ukuran font, atau gunakan mode mini 33 kolom (otomatis)                      |
| Tanpa argumen hanya muncul `--help`                              | stdin/stdout bukan TTY atau `GOODSEYE_NO_SHELL=1`           | Jalankan `bash goodseye.sh shell` di terminal interaktif                                            |
| Scan ditolak karena scope                                        | Target belum masuk allowlist                                | `goodseye scope add --engagement <nama> --target <domain> --type domain`, lalu pakai `--engagement` |
| Semua request dibalas 403/429                                    | Rate terlalu tinggi atau WAF                                | Turunkan concurrency, naikkan delay, aktifkan backoff; jangan spam                                  |
| DNS terlihat dari ISP saat pakai proxy                           | Proxy resolve DNS lokal / port scan tidak lewat proxy       | Gunakan `socks5h://` atau VPN/exit node untuk cakupan penuh                                         |
| OOB tidak menerima event                                         | Domain callback diblokir target atau server OOB bermasalah  | Ganti ke self-hosted Interactsh/domain lain, uji lewat menu 8 → 2 (`oob test`)                      |
| Alert monitor tidak terkirim                                     | Kanal belum dibuat/nonaktif, ambang severity terlalu tinggi | Cek menu 9 → 8, tes kirim; cek `monitor list` dan `--notify-severity`                               |
| Cron monitor tidak jalan                                         | Path Docker/repo salah di cron                              | Gunakan path absolut; uji manual `docker compose run --rm goodseye monitor run-due`                 |
| Laporan kosong                                                   | Scan belum menemukan temuan / template tidak cocok          | Cek log job, tag template vs fingerprint, pastikan auth profile valid                               |
| Lupa password admin                                              | —                                                           | `goodseye reset-password [--username geng]` dari mesin yang punya `~/.goodseye`                     |

---

## 12. Keamanan Data & Publikasi GitHub

- Password user: Argon2id, tidak pernah disimpan/ditampilkan plaintext.
- Auth profile, API key integrasi, kanal notifikasi, dan secret OOB: terenkripsi di SQLite dengan `~/.goodseye/key`.
- Token/cookie/secret di-redact dari log dan laporan; tampilan daftar memakai nilai ter-mask.
- Folder `~/.goodseye` dan `key` harus di-backup terenkripsi dan tidak dibagikan. Jika `key` hilang, secret terenkripsi tidak bisa dipulihkan.
- Update dependency secara berkala di venv terpisah setelah snapshot/backup.
- Backend web lama (`goodseye/web/`) masih menyimpan mekanisme sesi/CSRF/audit untuk kompatibilitas test, tetapi bukan bagian dari antarmuka CLI dan tidak dijalankan oleh `goodseye.sh`, Docker image, maupun perintah CLI.

### Sebelum push ke GitHub

Repo ini sudah memiliki `.gitignore` khusus (lihat README). Biasakan memeriksa:

```bash
git status --short --ignored
git check-ignore -v .goodseye/db.sqlite .env server.key reports/laporan.html
```

Pastikan tidak ada `db.sqlite`, `key`, `config.json` runtime, `.env`, laporan/ekspor NIK, atau log yang ikut ter-stage. `.gitignore` **tidak** mengabaikan `goodseye/data/`, `wordlists/`, `goodseye/plugins/templates/`, `tests/`, dan `scripts/` karena semuanya bagian source.
