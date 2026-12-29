# Goods Eye — Plan Implementasi (v2)

> **Catatan arsip:** dokumen ini adalah rencana desain awal v2 yang berpusat pada panel web/PWA. Implementasi akhir **mempensiunkan dashboard web** dan memakai **CLI interaktif + bash** sebagai antarmuka utama (banner ASCII neon hijau bersayap, menu bernomor, perintah CLI langsung). Lihat [README.md](./README.md) dan [docs.md](./docs.md) untuk cara pakai yang berlaku. Backend web lama hanya tersisa untuk kompatibilitas test.

**Branding:** Goods Eye · *Developed by Geng*  
**Stack:** Python 3.11+ · CLI/bash · SQLite · (rencana awal: FastAPI · WebSocket · PWA)  
**Runtime:** Android via Termux (utama) atau Linux/macOS/WSL/VPS/Docker  
**Akses:** Terminal → CLI interaktif + perintah `goodseye`  
**Dokumentasi penggunaan & OPSEC:** [docs.md](./docs.md)

---

## 1. Tujuan & Ruang Lingkup

Goods Eye adalah toolkit security testing / bug bounty modular yang:

- Dijalankan dari HP (Termux) atau server, diakses lewat web terminal dan dashboard mobile-friendly.
- Diamankan dengan login password (hash Argon2id), ganti password dari dalam aplikasi, rate-limit login, dan opsional TOTP 2FA.
- Menyediakan modul recon, OSINT, network scan, web enumeration, API/GraphQL fuzzing, vulnerability check, OOB blind testing, source review multi-bahasa, utilities, diff/monitoring, dan reporting.
- Menyimpan hasil ke database, menampilkan temuan di dashboard, dan export laporan HTML/JSON/Markdown.
- Menegakkan scope allowlist per engagement (domain/wildcard/IP/CIDR) dan rate limit agar aktivitas terkontrol.

Branding **Goods Eye** dan footer **Developed by Geng** tampil di UI, banner CLI, dan laporan.

**Catatan teknis HP:** Termux non-root hanya mendukung TCP connect scan, bukan raw/SYN socket. Mode SYN scan disediakan opsional jika root/nmap tersedia. Web terminal tetap memberi shell penuh di dalam Termux.

---

## 2. Arsitektur

```
┌──────────────────────────────┐
│   HP / Browser (PWA)         │
│  xterm.js · Dashboard · UI   │
└──────────────┬───────────────┘
               │ HTTPS / WSS (Tailscale / VPN / reverse proxy TLS)
┌──────────────▼───────────────┐
│  FastAPI Backend (Termux/VPS)│
│  Auth · API · WebSocket PTY  │
│  Job Manager · Scope Guard   │
│  OOB Manager · Diff Engine   │
└───────┬──────────────┬───────┘
        │              │
┌───────▼──────┐ ┌─────▼─────────┐
│ SQLite DB    │ │ Python Modules│
│ users/scans/ │ │ osint/recon/  │
│ findings/... │ │ network/web/  │
│              │ │ vuln/source/  │
└──────────────┘ └───────────────┘
```

**Dua mode deployment:**

- **Mode Lokal (default):** Backend jalan di Termux, bind `127.0.0.1:8080`, dibuka dari Chrome HP. Akses dari perangkat lain melalui Tailscale.
- **Mode Remote:** Backend di VPS Linux/Docker, diakses via Tailscale atau domain HTTPS dari HP.

---

## 3. Autentikasi & Keamanan Akun

- Tabel `users`: username default `geng` (bisa diubah), `password_hash` Argon2id, `totp_secret`, `created_at`, `last_login`.
- Tabel `sessions`: hash token, expiry, IP, user-agent, revoked.
- Halaman `/login` mobile-friendly.
- **Ganti password** di Settings: wajib current password + new password (minimal 12 karakter), rehash, dan revoke semua session lain.
- Proteksi: rate-limit login per IP+username (5 percobaan / 15 menit → lockout sementara), cookie `HttpOnly + SameSite=Strict + Secure`, CSRF token, security headers (CSP, X-Frame-Options, dll).
- Opsional: TOTP 2FA + recovery codes.
- Audit log untuk login, ganti password, perubahan auth profile, dan eksekusi scan.
- Reset password hanya bisa dari akses lokal ke mesin backend (`~/.goodseye`).

---

## 4. Web Terminal

- Frontend: **xterm.js** + fit addon + web-links addon, toolbar mobile (Ctrl, Esc, Tab, panah, paste).
- Backend: WebSocket `/ws/terminal`, PTY (`pty`/`ptyprocess`) ke shell Termux (`$PREFIX/bin/bash` atau `sh`), dukungan resize `TIOCSWINSZ`, multi-tab, idle timeout.
- Dua mode:
  - **Safe Console:** hanya menjalankan subcommand `goodseye`.
  - **Full Shell:** toggle di Settings, wajib konfirmasi password, dengan tombol "Lock Terminal".
- Validasi origin WebSocket + session token; terminal dimatikan saat logout.

---

## 5. Core Engine

- `scope.py`: allowlist domain/wildcard/IP/CIDR; engine menolak target di luar scope.
- `http.py`: client async berbasis `httpx` dengan rate limiter, retry, timeout, user-agent kustom, proxy opsional, dan dukungan auth profile.
- `jobs.py`: job queue in-process, streaming log via WebSocket, cancel job, riwayat scan.
- `findings.py`: skema temuan + skor severity (CVSS, CWE).
- `logger.py`: log terstruktur ke file + audit DB.
- `crypto.py`: enkripsi secret (auth profiles, API key, OOB secret) dengan Fernet/AES-GCM, key lokal di `~/.goodseye/`.
- `tech.py`: fingerprint bahasa/framework untuk memilih template & wordlist yang relevan.

---

## 6. Modul Recon

- DNS lookup (A, AAAA, MX, TXT, NS, CNAME), reverse DNS, WHOIS/RDAP.
- Subdomain enumeration: Certificate Transparency (crt.sh), passive sources opsional, DNS brute-force async + wildcard detection.
- Subdomain takeover deep fingerprint (S3, GitHub Pages, Heroku, Azure, Shopify, dll).
- URL/asset discovery: Wayback CDX, `robots.txt`, `sitemap.xml`, ekstraksi endpoint & parameter dari file JavaScript.
- Passive DNS / DNS history / reverse WHOIS via API opsional.

---

## 7. Modul Network

- Async TCP connect port scanner (top-1000 default, concurrency & timeout configurable).
- Banner grabbing & service fingerprint.
- TLS inspection: SAN, issuer, expiry, protokol/cipher.
- Opsional: SYN scan (root), UDP scan (jika nmap tersedia via adapter).
- Exposure checks read-only: Docker API, Kubernetes API, Jenkins, Redis/Mongo/Elasticsearch tanpa auth, FTP anonymous.
- Default credential check opt-in + rate-limited.

---

## 8. Modul Web Enumeration + API/GraphQL Fuzzing

- Crawler same-domain (depth & page limit), kumpulkan URL, form, parameter.
- Content discovery berbasis wordlist (filter status/size/length, recursion opsional) dengan ekstensi sesuai tech stack.
- Virtual host discovery (fuzzing Host header).
- Tech fingerprinting: header, cookie, meta HTML, favicon hash, versi library JS.
- **API Fuzzing:**
  - OpenAPI/Swagger (JSON/YAML) → endpoint, method, parameter, body schema, security scheme.
  - GraphQL: deteksi endpoint, introspection, schema dump, query/mutation fuzzing.
  - Import Postman collection v2.1 dan HAR.
  - JSON body mutation, method/parameter fuzzing, hidden parameter discovery, content-type switching.
  - IDOR/BOLA comparison antar-role (opsional dengan dua auth profile).
- **SPA support:** crawl JS bundle, ekstrak endpoint/GraphQL/API routes, source map `.map`.

---

## 9. Modul Vulnerability + Blind OOB

### Passive
- Security headers, cookie flags, CORS misconfig, TLS weakness, exposed files (`.git`, `.env`, backup), directory listing.

### Active (non-destructive)
- Reflected XSS probe, error-based/time-based SQLi heuristic, open redirect, SSRF probe, LFI/path traversal, command injection timing probe, CSRF token check, host header injection.
- Setiap check punya payload aman, rate-limit, dan confidence scoring untuk mengurangi false positive.

### Blind OOB (Interactsh / callback)
- Lihat bagian 11.

### Utilitas tambahan
- Adapter opsional untuk `nuclei`/`nmap` jika terpasang; core tetap 100% Python.
- JWT analyzer: `alg:none`, weak secret wordlist, `kid` injection, claim analysis.
- Auth testing: default credential check (opt-in), rate-limit detection, multi-role IDOR/BOLA.

---

## 10. Modul OSINT

Folder: `goodseye/modules/osint/`

### 10.1 Email & Breach OSINT (`email_breach.py`)
- **Email discovery:** scrape halaman publik (team/contact/about), ekstraksi email dari HTML/JS, generate kandidat dari nama + domain (`first.last`, `flast`, `first`, dll).
- **Validasi:** syntax check, MX lookup, opsi SMTP RCPT probe (rate-limited, off by default).
- **Breach check:** adapter HIBP API (key opsional), Pwned Passwords, opsional Dehashed/LeakCheck jika ada key; fallback sumber gratis.
- **Employee/author intel:** anggota org GitHub (API), halaman team publik, metadata commit author; tidak scrape LinkedIn.
- **Gravatar & profile check:** hash MD5 email → cek Gravatar, link profil publik.
- Output: `email`, `source`, `confidence`, `breaches[]`.

### 10.2 GitHub / Secret Scanning (`github_secrets.py`)
- **Sumber:** GitHub repository search, code search API (butuh token), commit/gist search, repo lokal, dan file JS/map hasil crawler.
- **Regex secret library** + entropi Shannon:
  - AWS (`AKIA...`, secret key context), Google API (`AIza...`), GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_`), GitLab (`glpat-`), Slack (`xox[baprs]-`), Stripe (`sk_live_`, `rk_live_`), Twilio, SendGrid, Mailgun, npm, PyPI, Firebase, Heroku, Azure connection string, OpenAI/Anthropic key patterns, JWT, private key block (`BEGIN ... PRIVATE KEY`), DB URI (`postgres://`, `mysql://`, `mongodb+srv://`), generic `api_key|secret|token|password` dengan context window.
- **Allowlist & entropy filter** untuk menekan false positive (mis. `AKIAIOSFODNN7EXAMPLE`).
- **Opsional liveness verification** (read-only, off by default): AWS STS `GetCallerIdentity`, GitHub `/user`, Google API key quota check.
- **Output:** tipe secret, nilai ter-mask, lokasi (repo/file/commit/URL), entropy, confidence.

### 10.3 Cloud Bucket Enumeration (`cloud_buckets.py`)
- **S3:** virtual-host & path-style, deteksi region, cek `200 listing`, `403 exists-private`, `404 not found`, cek permission baca (`?list-type=2`, `?acl`, `?policy`).
- **GCS:** `storage.googleapis.com/<bucket>`, deteksi public listing.
- **Azure Blob:** `https://<account>.blob.core.windows.net/<container>?restype=container&comp=list`.
- **Opsional:** DigitalOcean Spaces, Backblaze B2, Cloudflare R2.
- **Permutation engine:** variasi nama (`target`, `target-dev`, `target-backup`, `target-assets`, dll) + wordlist `wordlists/buckets.txt`.
- **Read-only by default**; write-permission test hanya opt-in dengan file uji yang langsung dihapus.
- Output: provider, bucket, URL, status, jumlah objek (jika listing publik), permission flags.

### 10.4 Phone / Username / IP Intelligence (`intel.py`)
- **IP intelligence:** Shodan InternetDB (gratis, tanpa key) → open ports, hostnames, tags, CVE; Shodan API, Censys v2, VirusTotal, AbuseIPDB, GreyNoise, IPinfo/ip-api — adapter opsional dengan API key di Settings.
- **Phone intelligence:** parsing `phonenumbers` → negara, carrier, timezone, line type; format variants; adapter API opsional.
- **Username intelligence:** Sherlock-style async check ke daftar situs publik (`sites.json`), termasuk GitHub/Reddit/Keybase/Telegram; output URL profil.
- Semua adapter degradasi anggun jika API key tidak ada; rate-limit per provider; hasil masuk findings/assets.

### 10.5 Advanced OSINT Tambahan
- Cloud asset discovery: bucket + IP → ASN/netblock mapping.
- Document metadata analyzer: PDF/DOCX/XLSX/JPEG EXIF dari file publik yang ditemukan crawler.
- Google dork generator (menghasilkan query link, bukan scraping).

---

## 11. Out-of-Band (OOB) / Interactsh Integration

Core: `core/oob.py` + `modules/vuln/blind.py`

- **Provider:**
  1. **Interactsh public server** (default, tanpa inbound port — cocok untuk Termux/HP): register correlation ID, generate unique host, polling async.
  2. **Self-hosted Interactsh** (configurable URL).
  3. **Custom webhook/DNS callback** bawaan (butuh endpoint publik, mis. VPS).
- **Siklus:** generate unique subdomain/token per probe → inject → polling event → cocokkan token → simpan `oob_interactions` → buat finding.
- **Vektor blind:** Blind SSRF, Blind XSS, Blind Command Injection, Blind SQLi (DNS/HTTP callback engine-specific), XXE OOB, Log4Shell/JNDI, SSTI OOB (Jinja2, Twig, Smarty, Go template).
- **UI:** halaman **OOB Sessions** (host aktif, probe pending, interaksi masuk, expiry), notifikasi dashboard.
- Data terenkripsi at rest dan tidak muncul di log/report.

---

## 12. Authenticated Scanning

### 12.1 Auth Profiles (`core/authprofiles.py`)
- Tabel `auth_profiles`: tipe **Header statis (Bearer/API key), Cookie, Basic Auth, Custom Headers, Form Login (auto-capture cookie + refresh), OAuth2 client credentials (opsional)**.
- Secret dienkripsi, di-mask di UI/API/log/report.
- **Session lifecycle:** deteksi 401/403/redirect ke login → auto re-login/refresh; tandai scan sebagai authenticated.
- Bisa di-assign per scan: `--auth-profile userA`.
- Opsional multi-role profile (userA vs userB) untuk uji IDOR/BOLA.

### 12.2 API/GraphQL
- OpenAPI/Swagger parser, GraphQL introspection + fuzzing, Postman/HAR import, JSON fuzzing, hidden parameter discovery.

---

## 13. Diff & Monitoring Aset

Core: `core/diff.py` + `modules/monitor/`

- **Snapshot:** setiap scan menyimpan `asset_snapshots` dengan normalized key (`subdomain`, `ip:port/service`, `url+status+len+title+hash`).
- **Diff engine:** bandingkan baseline/scan terakhir vs sekarang:
  - subdomain baru/hilang, port baru/tertutup, perubahan service/banner;
  - perubahan HTTP status (mis. 403 → 200), title, length, body hash;
  - URL/endpoint/JS file/parameter baru;
  - perubahan TLS cert, bucket publik baru, secret baru terdeteksi.
- **Alerting:** notifikasi dashboard + webhook (Discord, Slack, Telegram) + SMTP email; severity threshold; watchlist aset.
- **Scheduler:** `goodseye monitor add <engagement> --interval 24h --notify telegram`; scheduler in-process saat web server berjalan (Termux) + dukungan cron/systemd di VPS.
- **CLI:** `goodseye diff --engagement target --from 12 --to 15`, export diff report.

---

## 14. YAML Plugin / Template Loader

Core: `core/templates.py` + `plugins/loader.py`, `plugins/schema.py`, `plugins/templates/`

- Lokasi: `plugins/templates/*.yaml` (bawaan) dan `~/.goodseye/templates/` (user), hot-reload, enable/disable per template, filter tag/severity.
- Fitur schema:
  - `info`: id, name, author, severity, tags, cvss, cwe, description, reference, remediation.
  - `requests[]`: method, path, headers, body, multi-step, cookie-reuse, redirects.
  - `payloads` + attack mode (`sniper`, `pitchfork`, `clusterbomb`, `batteringram`).
  - `matchers`: `status`, `word`, `regex`, `size`, `header`, `binary`, `dsl` (sandboxed), `oob`, `time`.
  - `extractors`: regex/json/kval; `stop-at-first-match`.
  - variabel: `{{BaseURL}}`, `{{Hostname}}`, `{{randstr}}`, `{{oob.url}}`, `{{token}}`, header auth profile.
- **Keamanan loader:** tidak ada eksekusi kode/shell; request hanya lewat HTTP client engine (scope + rate limit ditegakkan); batas jumlah request/timeout; template `intrusive: true` harus diizinkan eksplisit.
- **Kompatibilitas:** importer subset template gaya Nuclei (HTTP requests, matchers, extractors).
- CLI: `goodseye templates validate <file>`, `goodseye templates list`, `goodseye templates import <url/zip>`.

Contoh template:

```yaml
id: laravel-debug-exposure
info:
  name: Laravel Debug / Telescope Exposed
  author: geng
  severity: medium
  tags: [php, laravel, misconfig]
  cwe: CWE-489
  cvss: 5.3
requests:
  - method: GET
    path:
      - "{{BaseURL}}/_ignition/health-check"
      - "{{BaseURL}}/telescope"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex: ["(?i)ignition|laravel telescope"]
```

```yaml
id: blind-ssrf-oob
info:
  name: Blind SSRF via URL Parameter
  severity: high
  tags: [ssrf, blind, oob]
requests:
  - method: GET
    path:
      - "{{BaseURL}}/fetch?url={{oob.url}}"
    matchers:
      - type: oob
        protocol: [dns, http]
```

---

## 15. Advanced Multi-Language (PHP, TypeScript/JavaScript, Go, Python)

Goods Eye tetap ditulis 100% Python; dukungan lintas bahasa berarti engine mengenali, memindai, dan menganalisis aplikasi/repo dalam kelima bahasa tersebut.

### 15.1 Auto Fingerprint & Tech Stack Mapping (`core/tech.py`)
- Deteksi PHP (+Laravel, WordPress, CodeIgniter, Symfony), Node/TS (+Express, Next.js, NestJS, React, Vue, Angular), Go (+Gin, Echo, Fiber), Python (+Django, Flask, FastAPI).
- Fingerprint memilih otomatis template YAML bertag sesuai stack, ekstensi wordlist, dan language-specific checks.

### 15.2 Dynamic Language-Specific Checks
- **PHP:** `.env`, `phpinfo`, file backup (`.bak`, `.old`, `.swp`, `.phps`, `~`), `composer.json/lock`, Laravel Ignition/Telescope, WordPress user/plugin/theme enum + xmlrpc, LFI wrapper probes (`php://filter`), deserialization indicators, SSTI Twig/Smarty.
- **JS/TS:** JS bundle & `.map` analysis, endpoint/secret extraction, Next.js `/_next/data`, source map exposure, Node debug/`/metrics`, prototype pollution probe, Express path traversal, GraphQL, npm lock exposure.
- **Go:** `/debug/pprof/*`, `/debug/vars`, `/metrics`, Gin/Echo/Fiber debug/error leak, Go template SSTI probe, path traversal pattern.
- **Python:** Django `DEBUG` error page, `/admin`, Flask Werkzeug `/console`, `SECRET_KEY`/`settings.py` leak, FastAPI `/docs`, `/redoc`, `/openapi.json`, Jinja2/Mako SSTI probe.

### 15.3 Source Review (SAST-lite) + SCA (`modules/source/`)
- **Target:** repo lokal atau repo publik (GitHub URL), atau file source hasil temuan.
- **Rule pack YAML per bahasa:** `rules/php.yml`, `rules/javascript.yml`, `rules/typescript.yml`, `rules/golang.yml`, `rules/python.yml`.
- **Contoh deteksi:**
  - PHP: `eval`, `system/exec/shell_exec`, `include` dengan input user, `unserialize`, `extract`, SQL concat dari `$_GET/$_POST`, `preg_replace /e`.
  - JS/TS: `eval`, `new Function`, `child_process`, `innerHTML`, `dangerouslySetInnerHTML`, SSRF di `fetch/axios`, `jwt.verify` tanpa algoritma, NoSQL injection, prototype pollution.
  - Go: `os/exec` dengan input user, SQL via `fmt.Sprintf`, `filepath.Join` traversal, `text/template` dengan input user, `unsafe`, weak crypto.
  - Python: `eval/exec`, `subprocess(shell=True)`, `pickle.loads`, `yaml.load`, `os.system`, Django `mark_safe`, SQL f-string, `render_template_string`, `debug=True`, path traversal `open()`.
- **SCA (Software Composition Analysis):** deteksi manifest/lockfile (`composer.json/lock`, `package.json/lock`, `yarn.lock`, `pnpm-lock.yaml`, `go.mod/go.sum`, `requirements.txt`, `pyproject.toml`, `Pipfile.lock`, `poetry.lock`) → query **OSV.dev API** batch → daftar CVE, severity, fixed version, advisory link.
- **Secret scan repo:** termasuk history Git (diff commit) dan file biner/JS.
- Opsional: `tree-sitter` parser plugin untuk akurasi AST; fallback regex tetap jalan di Termux.

### 15.4 Payload / Vuln Coverage per Bahasa
- Template & probe dikelompokkan per tag stack (`php`, `wordpress`, `laravel`, `node`, `nextjs`, `react`, `go`, `python`, `django`, `flask`, `fastapi`).
- OOB probes untuk command injection, SSTI, SSRF, XXE yang disesuaikan runtime target.

---

## 16. Utilities

- HTTP Repeater mini (request builder + response viewer).
- Encoder/decoder: Base64, URL, Hex, HTML entity, ROT13.
- JWT inspector, hash identifier/compute.
- Payload generator (XSS, SQLi, SSTI, SSRF, command injection cheatsheet).
- Login form tester (wordlist + deteksi rate-limit).

---

## 17. Reporting & Automation

- Export laporan **HTML self-contained** (branding Goods Eye / Developed by Geng), JSON, Markdown.
- Dashboard: statistik scan, grafik severity, daftar temuan, detail evidence (request/response, redacted).
- Scan profile YAML: `recon-fast`, `web-full`, `bugbounty-default`, `api-full`.
- Pipeline runner: recon → enumeration → vuln checks → report.
- Diff report untuk monitoring aset.

---

## 18. Struktur Proyek

```
Goods-Eye/
├─ goodseye/
│  ├─ __init__.py
│  ├─ cli.py                 # goodseye init/web/recon/scan/osint/...
│  ├─ config.py · db.py · auth.py · crypto.py
│  ├─ web/
│  │  ├─ app.py
│  │  ├─ routes_auth.py
│  │  ├─ routes_api.py
│  │  ├─ routes_ws.py
│  │  └─ static/             # index.html, app.js, styles.css, xterm.js
│  ├─ core/
│  │  ├─ scope.py · http.py · jobs.py · findings.py · ratelimit.py · logger.py
│  │  └─ oob.py · diff.py · templates.py · tech.py · authprofiles.py
│  ├─ modules/
│  │  ├─ osint/              # email_breach.py, github_secrets.py, cloud_buckets.py, intel.py
│  │  ├─ recon/              # dns, subdomain, takeover, passive_dns, wayback, ...
│  │  ├─ network/            # portscan, banner, tls, exposure
│  │  ├─ webscan/            # crawler.py, content_discovery.py, vhost.py, js_analysis.py, api_fuzz.py, graphql.py
│  │  ├─ vuln/               # passive.py, active.py, blind.py, jwt_auth.py, lang_php.py, lang_js.py, lang_go.py, lang_python.py
│  │  ├─ source/             # scan_repo.py, sca_osv.py, secrets.py, rules/*.yml
│  │  ├─ monitor/            # scheduler.py, alerts.py
│  │  ├─ utils/
│  │  └─ report/
│  └─ plugins/
│     ├─ loader.py
│     ├─ schema.py
│     └─ templates/          # template YAML bawaan
├─ wordlists/                # buckets.txt, paths-php.txt, paths-js.txt, paths-go.txt, paths-python.txt, dll
├─ tests/
├─ scripts/                  # termux_setup.sh, run_web.sh, docker/
├─ pyproject.toml
├─ requirements.txt
├─ requirements-termux.txt
├─ Plan.md
├─ docs.md
└─ README.md
```

Data runtime di `~/.goodseye/`: `db.sqlite`, `config.json`, `key`, `reports/`, `logs/`, `templates/`.

---

## 19. Skema Database

```
users(id, username, password_hash, totp_secret, created_at, last_login)
sessions(id, user_id, token_hash, expires_at, ip, user_agent, revoked)
scopes(id, engagement, target, type, created_at)
scans(id, user_id, profile, status, started_at, finished_at, options_json)
findings(id, scan_id, target, module, name, severity, confidence, evidence, remediation, cwe, cvss, created_at)
assets(id, scan_id, kind, value, meta_json)
settings(key, value)
audit_log(id, user_id, action, detail, ip, created_at)
auth_profiles(id, name, type, headers_enc, cookies_enc, token_enc, login_flow_json, created_at, updated_at)
oob_sessions(id, scan_id, provider, correlation_id_enc, domain, created_at, expires_at)
oob_interactions(id, oob_session_id, probe_token, protocol, source_ip, raw_json, created_at)
asset_snapshots(id, scan_id, engagement, asset_key, asset_type, data_json, hash, created_at)
asset_diffs(id, engagement, from_scan, to_scan, change_type, asset_key, old_json, new_json, severity, created_at)
templates(id, template_id, name, severity, tags, enabled, source, updated_at)
notification_channels(id, type, config_enc, enabled)
code_scans(id, scan_id, target, language, findings_count, created_at)
```

---

## 20. Perintah CLI

```bash
goodseye init
goodseye web --host 127.0.0.1 --port 8080

goodseye recon example.com --scope example.com
goodseye scan https://example.com --profile bugbounty-default
goodseye scan https://target --auth-profile userA --profile api-full
goodseye report <scan_id> --format html

goodseye auth-profile add userA --bearer "..."      # atau via UI
goodseye oob status

goodseye osint email --domain example.com --breach
goodseye osint github --org example --token $GH_TOKEN
goodseye osint buckets --name example --permute
goodseye osint intel ip 1.2.3.4
goodseye osint intel username geng
goodseye osint intel phone +62812xxxx

goodseye diff --engagement example --from 12 --to 15
goodseye monitor add --engagement example --interval 24h --notify telegram

goodseye templates validate ./my-check.yaml
goodseye templates list --tags php
goodseye code scan ./repo --lang auto
goodseye source scan ./repo --sca
```

Di HP (Termux):

```bash
pkg install python clang openssl libxml2 libxslt
pip install -r requirements-termux.txt
goodseye init
termux-wake-lock
goodseye web --host 127.0.0.1 --port 8080
```

---

## 21. Fase Implementasi

| Fase | Isi | Acceptance Criteria |
|------|-----|---------------------|
| 0 | Fondasi repo, config, DB, CLI, branding | `goodseye --version` + DB siap |
| 1 | Auth, session, change password, Web UI shell | Login/ganti password/revoke session jalan |
| 2 | Web Terminal xterm.js + PTY | Terminal jalan di Chrome Android |
| 3 | Core engine + Auth Profiles terenkripsi | Secret ter-mask, session refresh bekerja |
| 4 | OOB Interactsh/callback manager | Blind SSRF/command injection terdeteksi via callback |
| 5 | Recon + subdomain takeover | Asset list + takeover finding |
| 6 | OSINT suite (email/breach, GitHub secrets, buckets, intel) | Semua submodul menghasilkan finding |
| 7 | Network scanner + exposure checks | Port/service scan + read-only exposure checks |
| 8 | Web enumeration + API/GraphQL fuzzing | OpenAPI/GraphQL schema ter-parse, endpoint ter-fuzz |
| 9 | Vuln checks passive/active + blind OOB + JWT/auth testing | Temuan dengan severity, evidence, confidence |
| 10 | YAML template engine + built-in templates | Template validasi, load, eksekusi multi-step + matcher |
| 11 | Multi-language SAST-lite + SCA OSV + language-specific checks | 5 bahasa terdeteksi/dianalisis, manifest → CVE OSV |
| 12 | Diff/Monitor + alerts | Diff scan lama vs baru + notifikasi webhook |
| 13 | Reporting, workflow, PWA/Termux hardening, testing | Install bersih Termux → scan → diff → report |

---

## 22. Pengujian

- **Unit test** (pytest): auth, hashing, session, scope guard, rate limiter, parser output modul, template loader.
- **Security test:** brute-force lockout, CSRF, session fixation, cookie flags, WebSocket tanpa session ditolak, secret tidak muncul di log/report.
- **Integration test:** terhadap target lab lokal (DVWA/Juice Shop) di container PC; mock server untuk OOB callback.
- **Template test:** validasi schema, matcher/extractor, batas request.
- **Multi-language test:** sample repo PHP, TS/JS, Go, Python untuk SAST/SCA.
- **Diff test:** snapshot sintetis untuk new/removed/changed asset.
- **Mobile test:** Chrome Android terhadap UI dan terminal (keyboard, resize, copy-paste).
- **Termux smoke test:** instalasi bersih → init → web → login → ganti password → scan → diff → report.

---

## 23. Risiko & Mitigasi

- **Termux dibunuh Android** → `termux-wake-lock`, tmux, persistent notification, kecualikan Termux dari optimasi baterai.
- **Non-root tidak bisa raw socket** → default connect scan; SYN opsional dengan root.
- **Dependency berat di Android** → minimal dependency; pakai Termux packages untuk cryptography/argon2; hindari Playwright di Termux.
- **Web terminal terekspos** → default bind `127.0.0.1`, remote via Tailscale/HTTPS, Argon2id, rate-limit, 2FA opsional.
- **API key OSINT bocor** → enkripsi at rest, mask di UI/log/report, file permission ketat.
- **Template berbahaya** → tanpa eksekusi kode, scope + rate limit ditegakkan, `intrusive` butuh izin eksplisit.
- **Performa HP** → async, concurrency default rendah, streaming hasil.

---

## 24. Keputusan Terbuka

1. API key OSINT: adapter Shodan/HIBP/Censys/GitHub langsung opsional, atau mulai sumber gratis dulu?
2. Liveness verification secret (AWS/GitHub key): default off — aktifkan?
3. Template compatibility: format native saja, atau tambah importer subset Nuclei-style?
4. SAST: mulai regex/YAML rule pack dulu, atau langsung pasang `tree-sitter` sebagai parser utama?
