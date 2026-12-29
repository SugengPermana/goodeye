# Fitur Goods Eye v2

**Goods Eye** — toolkit security testing / bug bounty modular berbasis **CLI + bash** untuk Termux (Android), Linux, macOS, WSL, Windows, dan Docker/VPS.

**Goods Eye · Developed by Geng** · versi `2.0.0` · Python 3.11+

---

## 1. Antarmuka & Pengalaman Pengguna

- **CLI interaktif sebagai antarmuka utama** (`goodseye`, `goodseye shell`, `bash goodseye.sh`)
  - Menu bernomor 1–15 yang ramah layar HP/Termux.
  - Bisa menerima perintah CLI langsung tanpa awalan `goodseye`.
  - Submenu dengan navigasi `0`/`b` untuk kembali dan `q` untuk ke menu utama.
- **Perintah CLI langsung** untuk scripting dan otomasi
  - `scan`, `recon`, `scope`, `nik`, `osint`, `code`, `source`, `templates`, `auth-profile`, `oob`, `monitor`, `diff`, `report`, `init`, `reset-password`, `profiles`, `shell`.
- **Banner ASCII neon hijau bersayap**
  - ASCII art wordmark + sayap kiri-kanan warna hijau neon (`\033[1;32m`).
  - Teks di bawah banner berwarna putih (`\033[1;37m`).
  - Ukuran responsif otomatis: 78, 69, dan 33 kolom.
  - Menghormati `NO_COLOR`, `TERM=dumb`, dan non-TTY; bisa dipaksa lewat `GOODSEYE_COLOR=always|never`.
- **Launcher bash multi-platform** (`goodseye.sh`)
  - Deteksi otomatis Termux, Linux, macOS, WSL, dan Git Bash.
  - Deteksi Python 3.11+ dan `.venv`.
  - Mode `--setup` untuk membuat virtualenv dan memasang dependency.
  - Preflight check dependency sebelum menjalankan CLI.
- **Mode non-interaktif**
  - Tanpa argumen di non-TTY menampilkan banner + bantuan.
  - `GOODSEYE_NO_SHELL=1` memaksa mode bantuan meskipun di TTY.

---

## 2. Penyimpanan Data & Keamanan

- **Database SQLite otomatis di perangkat**
  - Lokasi default: `~/.goodseye/db.sqlite` (di Termux tersimpan di home Termux).
  - Bisa diubah lewat env `GOODSEYE_HOME`.
  - Dibuat otomatis saat CLI/shell pertama kali dijalankan.
  - Mode WAL + foreign key + busy timeout.
- **Master key & enkripsi at-rest**
  - File `~/.goodseye/key` untuk enkripsi secret (Fernet).
  - Auth profile, API key integrasi, kanal notifikasi, dan secret OOB disimpan terenkripsi.
- **Redaksi secret**
  - Token, cookie, API key, dan password dimasking/diredaksi di tampilan, log, evidence, dan laporan.
- **Akun & autentikasi**
  - Password Argon2id.
  - 2FA TOTP opsional + recovery code.
  - `goodseye init` untuk inisialisasi user admin.
  - `goodseye reset-password` untuk reset lokal (opsional `--disable-2fa`).
  - Rate limit login/lockout dan audit log pada backend web lama.
  - CLI lokal tidak mewajibkan login.
- **Konfigurasi runtime**
  - `~/.goodseye/config.json` untuk default scan dan OOB.
  - `~/.goodseye/reports/`, `~/.goodseye/logs/`, `~/.goodseye/templates/`.

---

## 3. Core Engine

- **Scope allowlist per engagement**
  - Tipe aturan: domain, wildcard, IP, CIDR, URL.
  - Deny by default: scan tanpa `--scope` atau `--engagement` ditolak.
  - Subdomain takeover dan pengecekan aset mengikuti scope.
- **HTTP client async**
  - Berbasis `httpx`.
  - Delay, jitter, concurrency, timeout, retry/backoff, proxy, user-agent, verifikasi TLS.
  - Mendukung `socks5h://` untuk membawa DNS lewat proxy.
  - Integrasi auth profile per request.
- **Rate limiter token bucket**
  - Pembatasan laju request dan proteksi brute-force login.
- **Job manager in-process**
  - Antrian scan, streaming log, cancel, dan riwayat job.
- **Temuan & severity**
  - Skema finding terstruktur, normalisasi severity, penyimpanan ke database.
- **Wordlist loader**
  - Wordlist bawaan repo + tambahan dari user.
- **Fingerprint teknologi** (`core/tech.py`)
  - Deteksi bahasa/framework dari header, cookie, dan body.
- **Snapshot & diff engine**
  - Menyimpan snapshot aset per scan dan menghitung perubahan antar scan.
- **Template engine YAML**
  - Validasi schema, render variabel, matcher, extractor, attack mode, runner.
- **OOB manager**
  - Provider `interactsh_public`, `interactsh_self` (self-hosted), dan `webhook` callback.
  - Sesi, interaksi, token unik, dan penutupan sesi.

---

## 4. Recon

- **DNS records** (`recon/dns.py`)
- **WHOIS / RDAP** (`recon/whois.py`)
- **Enumerasi subdomain** (`recon/subdomain.py`)
  - Sumber pasif (CT logs) + brute-force wordlist ringan + deteksi wildcard.
- **Deteksi subdomain takeover** (`recon/takeover.py`)
- **Wayback Machine** (`recon/wayback.py`)
- **robots.txt / sitemap.xml**
- **Probe & fingerprint awal**
- **Profil terkait**
  - `recon-fast`: DNS, WHOIS/RDAP, subdomain, takeover, Wayback, probe, robots.

---

## 5. OSINT

- **Email discovery & breach** (`osint/email_breach.py`)
  - Pencarian nama/email pada domain atau URL.
  - Dukungan HIBP dan sumber breach lain bila API key diisi.
  - Gravatar lookup, GitHub org/repo correlation.
  - SMTP probe opt-in.
- **GitHub secret scanning** (`osint/github_secrets.py`)
  - Scan repo/organisasi, file JS, code search (butuh token).
  - Deteksi tipe secret, nilai termask, lokasi, entropy, confidence.
  - Verifikasi liveness token secara read-only (opt-in).
- **Cloud bucket enumeration** (`osint/cloud_buckets.py`)
  - Provider: AWS, GCS, Azure, DigitalOcean, Backblaze, R2.
  - Pengecekan read-only + permutasi nama.
  - Uji izin tulis non-destruktif hanya dengan `--allow-write`.
- **Intel IP / username / nomor telepon** (`osint/intel.py`)
  - Shodan InternetDB gratis sebagai fallback.
  - Integrasi API key: Shodan, Censys, VirusTotal, AbuseIPDB, GreyNoise, IPinfo, HIBP, Dehashed, LeakCheck, GitHub.
- **NIK Analyzer offline** (`osint/nik.py`)
  - Validasi NIK 16 digit.
  - Ekstraksi tanggal lahir, jenis kelamin, usia, nomor urut.
  - Pemetaan kode wilayah Kemendagri: 38 provinsi, 514 kabupaten/kota, 7.285 kecamatan.
  - Input satu NIK atau batch file (maks. 5.000 entri; CSV/TSV/TXT; BOM/header dilewati).
  - Output tabel, JSON, CSV, atau file.
  - **100% offline**: tidak ada lookup nama pemilik NIK; kolom nama hanyalah label dari input pengguna (`name_source: "input"` atau `null`).
  - Pencarian kode wilayah (`nik regions`).
- **Dork query generator**
  - Query untuk domain/email/org/username.

---

## 6. Network

- **Port scan TCP connect** (`network/portscan.py`)
  - Top-1000 port atau daftar kustom (`--ports 22,80,443,1-1024`).
- **Banner grabbing** (`network/banner.py`)
  - Identifikasi service dari banner.
- **Inspeksi TLS** (`network/tls.py`)
- **Pemeriksaan eksposur layanan read-only** (`network/exposure.py`)
  - Docker API, Kubernetes, Jenkins, Redis, MongoDB, Elasticsearch, FTP anonymous, dan lainnya.
- **Profil terkait**
  - `network-top1000`.

---

## 7. Web Scan

- **Crawler** (`webscan/crawler.py`)
- **Content discovery** (`webscan/content_discovery.py`)
  - Wordlist berbeda sesuai stack: common, PHP, Laravel, Django, FastAPI, Python, Go, JS, Next.js, WordPress.
- **Vhost discovery** (`webscan/vhost.py`)
- **Analisis JavaScript & source map** (`webscan/js_analysis.py`)
  - Ekstraksi endpoint/secret dari JS.
- **GraphQL** (`webscan/graphql.py`)
  - Introspection dan pengujian ringan.
- **API fuzzing** (`webscan/api_fuzz.py`)
  - OpenAPI/Swagger auto-detect, hidden parameter, content-type switching.
- **Fingerprint & passive checks**
- **Profil terkait**
  - `web-full`, `api-full`, `bugbounty-default`.

---

## 8. Vulnerability Testing

- **Passive checks** (`vuln/passive.py`)
  - Temuan non-intrusif dari response, header, error, file terekspos.
- **Active checks non-destruktif** (`vuln/active.py`)
- **Blind testing via OOB** (`vuln/blind.py`)
  - Blind SSRF, Blind XSS, Blind Command Injection, Blind SQLi, XXE OOB, JNDI/Log4Shell, SSTI OOB.
- **JWT analyzer** (`vuln/jwt_auth.py`)
  - Inspeksi klaim, `alg:none`, weak secret offline, `kid`, konfigurasi auth.
- **Pemeriksaan spesifik bahasa/framework**
  - PHP (`vuln/lang_php.py`)
  - JavaScript (`vuln/lang_js.py`)
  - Go (`vuln/lang_go.py`)
  - Python/Django (`vuln/lang_python.py`)

---

## 9. Template YAML

- **17 template bawaan** di `goodseye/plugins/templates/`:
  - Blind SSRF OOB
  - Blind XSS OOB
  - Directory listing
  - Django debug page
  - Exposed backup archive
  - Exposed `.env`
  - Exposed SQL dump
  - FastAPI OpenAPI exposed
  - Git config exposure
  - Go pprof exposed
  - GraphQL introspection
  - Laravel debug exposure
  - `phpinfo()` exposure
  - Prometheus metrics exposed
  - Spring Actuator env
  - Werkzeug console
  - WordPress user enum
- **Manajemen template**
  - `templates list` dengan filter tag/severity/enabled.
  - `templates validate` untuk validasi file.
  - `templates import` dari file/ZIP/URL.
  - `templates enable` / `disable`.
- **Keamanan template**
  - Template tidak bisa menjalankan shell/kode.
  - Template `intrusive: true` butuh opt-in `--allow-intrusive`.

---

## 10. Source Code Review (SAST + Secret + SCA)

- **SAST-lite multi-bahasa** (`source/scan_repo.py`)
  - PHP, JavaScript, TypeScript, Go, Python.
  - Pola berbahaya: `eval`, `exec`, `include` dengan input user, `pickle.loads`, `innerHTML`, `os/exec`, SQL concat, dll.
- **Secret scanning** (`source/secrets.py`)
  - Scan file repo + riwayat git.
- **SCA via OSV.dev** (`source/sca_osv.py`)
  - Manifest/lockfile: `composer.json`, `package.json`, `package-lock.json`, `go.mod`, `requirements.txt`, `pyproject.toml`, `poetry.lock`, dll.
  - Bisa dimatikan dengan `--no-sca` untuk mode offline.
- **Opsi**: `--lang`, `--exclude`, `--max-files`, `--no-secrets`, `--no-history`, `--json`, `--out`.

---

## 11. Diff & Monitoring

- **Diff antar scan** (`core/diff.py`, `goodseye diff`)
  - Subdomain baru/hilang.
  - Port baru/tertutup.
  - Perubahan status HTTP, title, length, hash.
  - URL/endpoint/JS/parameter baru.
  - Perubahan TLS cert, bucket publik, secret baru.
  - Format HTML/JSON/Markdown.
- **Monitor aset terjadwal** (`modules/monitor/scheduler.py`)
  - Tambah/daftar/enable/disable/hapus monitor.
  - Interval, profil scan, target, ambang severity notifikasi.
  - `monitor run <id>` dan `monitor run-due` untuk cron/systemd timer/Termux job.
- **Kanal notifikasi terenkripsi** (`modules/monitor/alerts.py`)
  - Telegram (`bot_token`, `chat_id`).
  - Discord / Slack (`webhook_url`).
  - Webhook generik (`url`, opsional `secret` header `X-GoodsEye-Secret`).
  - SMTP (`host`, `port`, `username`, `password`, `from`, `to`, `tls`).
  - Bisa dikelola dari menu **9 → 8** di CLI interaktif.
  - Tes kirim notifikasi.

---

## 12. Reporting

- **Laporan HTML self-contained** dengan branding Goods Eye / Developed by Geng.
- **Laporan JSON** dan **Markdown**.
- **Laporan diff** antar scan.
- **Opsi laporan**
  - `--no-assets`, `--no-diff`, `--out-dir`, `--stdout`.
- **Redaksi otomatis** untuk secret/token di laporan dan evidence.
- Laporan default tersimpan di `~/.goodseye/reports/`.

---

## 13. Auth Profiles

- Tipe yang didukung:
  - Bearer token.
  - API key (header/query).
  - Basic auth.
  - Cookie.
  - Custom header.
  - Form login (auto-capture/refresh).
  - OAuth2 client credentials.
- Secret dienkripsi at-rest dan dimasking saat ditampilkan.
- CLI: `auth-profile add/list/remove`; input rahasia lewat prompt tanpa echo di CLI interaktif.

---

## 14. Utilitas Operator

- **Encoder / decoder**: Base64, Base64URL, URL, hex, HTML entity, ROT13, binary.
- **JWT inspect**: decode header/payload tanpa verifikasi.
- **Hash tools**: hitung hash semua algoritma yang didukung.
- **Identifikasi hash**: tebak kemungkinan algoritma dari panjang/pola.
- **HMAC**: md5/sha1/sha256/sha384/sha512.
- **Payload cheatsheet** per kategori dengan filter kata kunci.
- **Dork builder**.

---

## 15. Profil Scan Bawaan

| Profil              | Fokus                                                                                      |
| ------------------- | ------------------------------------------------------------------------------------------ |
| `recon-fast`        | DNS, WHOIS/RDAP, subdomain, takeover, Wayback, probe, robots                               |
| `network-top1000`   | Port scan top-1000 + banner + TLS + exposure                                               |
| `web-full`          | Fingerprint, crawl, content discovery, vhost, JS, GraphQL, template, vuln, language checks |
| `bugbounty-default` | Pipeline lengkap recon → network → web → API/GraphQL → template → vuln + blind OOB → JWT   |
| `api-full`          | OpenAPI/Swagger, GraphQL, hidden parameter, API fuzzing, JWT                               |
| `nik-scan`          | Analisis NIK offline                                                                       |

---

## 16. Deployment & Multiplatform

- **Termux / Android**
  - `bash scripts/termux_setup.sh` atau `bash goodseye.sh --setup`.
  - Dependency CLI minimal tanpa FastAPI/uvicorn/websockets untuk menghindari kompilasi bermasalah di Android.
- **Linux / macOS / WSL**
  - Virtualenv Python 3.11+, `pip install -r requirements.txt && pip install -e .`.
- **Windows / Git Bash**
  - `goodseye.sh` mendeteksi `.venv/Scripts/python.exe`.
- **Docker / VPS**
  - Image CLI-first, entrypoint `goodseye`, default `CMD ["shell"]`.
  - Tanpa port web yang di-publish.
  - Data di volume `/data` (`GOODSEYE_HOME=/data`).
  - Cocok untuk cron monitoring: `docker compose run --rm goodseye monitor run-due`.
- **Keamanan `.gitignore`**
  - Mengabaikan `.venv`, cache build, `~/.goodseye`, `*.sqlite*`, `key`, `config.json`, `.env`, laporan, ekspor NIK, log, HAR/PCAP, secret SSH/GPG/cloud.
  - Tidak mengabaikan source penting (`goodseye/data/`, `wordlists/`, template, tests, scripts, docs).
