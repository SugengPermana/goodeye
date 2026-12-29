/* ==========================================================================
   Goods Eye v2 — Panel Operator (SPA)
   Goods Eye · Developed by Geng
   Modul: API client, router hash, dashboard iris, scan/findings/assets,
   NIK offline, scope/auth profile, kode, diff/monitor, OOB, laporan,
   template, utilitas, pengaturan, terminal web.
   ========================================================================== */
(() => {
  'use strict';

  // ------------------------------------------------------------------------
  // Helper dasar
  // ------------------------------------------------------------------------
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const SEVS = ['critical', 'high', 'medium', 'low', 'info'];
  const SEV_COLORS = {
    critical: '#f04f4f', high: '#f28c3a', medium: '#e7b33d',
    low: '#7fb77e', info: '#6fb7c4',
  };
  const SEV_LABEL = { critical: 'critical', high: 'high', medium: 'medium', low: 'low', info: 'info' };
  const STATUSES = ['queued', 'running', 'done', 'failed', 'cancelled'];

  const S = {
    boot: null,
    csrf: '',
    profiles: [],
    meta: null,
    settings: null,
    live: new Map(),
    jobsKnown: new Map(),
    jobsWs: null,
    jobsWsRetry: 0,
    jobsWsTimer: null,
    jobsPing: null,
    pageUnloading: false,
    loggingOut: false,
    currentTab: 'dashboard',
    currentSub: '',
    dialog: { promptResolve: null, confirmResolve: null },
    scans: { limit: 20, offset: 0, status: '', q: '', total: 0, items: [], timer: null },
    findings: { limit: 25, offset: 0, severity: '', q: '', total: 0, items: [], bySeverity: {}, timer: null },
    assets: { limit: 50, offset: 0, kind: '', q: '', total: 0, items: [], timer: null, kindsLoaded: false },
    modal: null,
    nik: { batch: null, lastText: '', lastRef: '', single: null },
    scopes: [], engagements: [], scopesFilter: '',
    authProfiles: [],
    dork: { recon: [], util: [] },
    code: { current: null, history: [] },
    diff: { data: null, result: null, monitors: [], channels: [], channelTypes: {}, status: null, lastResult: null },
    oob: { status: null, sessions: [], interactions: [], selected: null },
    reports: [],
    templates: { items: [], errors: [] },
    payloads: { map: null, loaded: false },
    settingsLoaded: false,
    twofa: { secret: null, uri: null, codes: null, busy: false },
    security: { sessions: [] },
    terminal: {
      term: null, fit: null, ws: null, created: false, mode: 'safe',
      state: 'idle', connectTimer: null, resizeTimer: null,
    },
  };

  class ApiError extends Error {
    constructor(message, status, data) {
      super(message || 'Permintaan gagal');
      this.name = 'ApiError';
      this.status = status || 0;
      this.data = data || null;
    }
  }

  function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (c) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
    ));
  }

  function fmtWhen(value, withTime = true) {
    if (!value) return '—';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    try {
      const opts = withTime
        ? { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false }
        : { day: '2-digit', month: 'short', year: 'numeric' };
      return new Intl.DateTimeFormat('id-ID', opts).format(d);
    } catch (_e) {
      return d.toISOString().replace('T', ' ').slice(0, withTime ? 16 : 10);
    }
  }

  function fmtFull(value) {
    if (!value) return '—';
    const d = new Date(value);
    if (Number.isNaN(d.getTime())) return String(value);
    try {
      return new Intl.DateTimeFormat('id-ID', {
        day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false,
      }).format(d);
    } catch (_e) {
      return d.toISOString();
    }
  }

  function fmtClock(date = new Date()) {
    try {
      return new Intl.DateTimeFormat('id-ID', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }).format(date);
    } catch (_e) {
      return date.toTimeString().slice(0, 8);
    }
  }

  function fmtBytes(n) {
    const num = Number(n) || 0;
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / (1024 * 1024)).toFixed(1)} MB`;
  }

  function fmtDuration(seconds) {
    const s = Math.max(0, Math.round(Number(seconds) || 0));
    if (s < 60) return `${s} dtk`;
    if (s < 3600) return `${Math.floor(s / 60)} mnt ${s % 60} dtk`;
    if (s < 86400) return `${Math.floor(s / 3600)} jam ${Math.floor((s % 3600) / 60)} mnt`;
    return `${Math.floor(s / 86400)} hari ${Math.floor((s % 86400) / 3600)} jam`;
  }

  function durBetween(start, end) {
    if (!start || !end) return '—';
    const a = new Date(start).getTime();
    const b = new Date(end).getTime();
    if (Number.isNaN(a) || Number.isNaN(b) || b < a) return '—';
    return fmtDuration((b - a) / 1000);
  }

  function safeJson(obj, space = 2) {
    if (obj === null || obj === undefined) return '';
    if (typeof obj === 'string') return obj;
    try { return JSON.stringify(obj, null, space); } catch (_e) { return String(obj); }
  }

  function numOrNull(value) {
    if (value === null || value === undefined || String(value).trim() === '') return null;
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }

  function intOr(value, fallback = 0) {
    const n = parseInt(value, 10);
    return Number.isFinite(n) ? n : fallback;
  }

  function normSev(value) {
    const s = String(value || '').trim().toLowerCase();
    return SEVS.includes(s) ? s : 'info';
  }

  function normStatus(value) {
    const s = String(value || '').trim().toLowerCase();
    return STATUSES.includes(s) ? s : 'unknown';
  }

  function errorText(data, fallback) {
    if (!data) return fallback;
    if (typeof data === 'string') return data;
    const detail = data.detail;
    if (typeof detail === 'string' && detail.trim()) return detail;
    if (Array.isArray(detail) && detail.length) {
      return detail.map((d) => {
        if (typeof d === 'string') return d;
        const loc = Array.isArray(d.loc) ? d.loc.filter((x) => x !== 'body').join('.') : '';
        return (loc ? `${loc}: ` : '') + (d.msg || d.message || safeJson(d));
      }).join('; ');
    }
    if (detail && typeof detail === 'object') return detail.message || safeJson(detail);
    if (data.error) return String(data.error);
    if (data.message) return String(data.message);
    return fallback;
  }

  function redirectLogin() {
    const next = encodeURIComponent(location.pathname + location.search + location.hash);
    location.assign(`/login?next=${next}`);
  }

  async function api(path, opts = {}) {
    const method = String(opts.method || 'GET').toUpperCase();
    const headers = Object.assign({ Accept: 'application/json' }, opts.headers || {});
    let body;
    if (opts.body !== undefined && opts.body !== null) {
      if (typeof opts.body === 'string' || opts.body instanceof FormData) {
        body = opts.body;
      } else {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(opts.body);
      }
    }
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      headers['X-CSRF-Token'] = S.csrf || '';
    }
    let res;
    try {
      res = await fetch(path, {
        method, headers, body, credentials: 'same-origin', cache: 'no-store',
        signal: opts.signal,
      });
    } catch (err) {
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError('Tidak dapat terhubung ke server Goods Eye.', 0, null);
    }
    if (res.status === 401) {
      redirectLogin();
      throw new ApiError('Sesi berakhir. Mengalihkan ke halaman masuk…', 401, null);
    }
    const ctype = res.headers.get('content-type') || '';
    let data = null;
    if (ctype.includes('application/json')) {
      data = await res.json().catch(() => null);
    } else {
      const text = await res.text().catch(() => '');
      data = text ? { ok: res.ok, error: res.ok ? '' : text } : null;
    }
    if (!res.ok) {
      throw new ApiError(errorText(data, `Permintaan gagal (HTTP ${res.status}).`), res.status, data);
    }
    if (data && typeof data === 'object' && data.ok === false) {
      throw new ApiError(errorText(data, 'Permintaan ditolak.'), res.status, data);
    }
    return data;
  }

  async function apiDownload(path, body, fallbackName) {
    const res = await fetch(path, {
      method: 'POST', credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': S.csrf || '' },
      body: JSON.stringify(body || {}),
    });
    if (res.status === 401) { redirectLogin(); throw new ApiError('Sesi berakhir.', 401, null); }
    if (!res.ok) {
      let data = null;
      try { data = await res.json(); } catch (_e) { /* bukan JSON */ }
      throw new ApiError(errorText(data, `Gagal mengunduh berkas (HTTP ${res.status}).`), res.status, data);
    }
    const blob = await res.blob();
    let name = fallbackName || 'goodseye-export';
    const cd = res.headers.get('content-disposition') || '';
    const match = /filename="?([^";]+)"?/i.exec(cd);
    if (match) name = match[1].trim();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    return name;
  }

  // ------------------------------------------------------------------------
  // Toast, busy, clipboard, dialog
  // ------------------------------------------------------------------------
  function toast(message, kind = 'info', ms = 4200) {
    const host = $('#toasts');
    if (!host) return;
    const el = document.createElement('div');
    el.className = `toast toast--${kind}`;
    el.textContent = String(message);
    host.appendChild(el);
    while (host.children.length > 5) host.firstElementChild.remove();
    setTimeout(() => {
      el.classList.add('is-leaving');
      setTimeout(() => el.remove(), 260);
    }, Math.max(1200, ms));
  }

  async function withBusy(btn, fn, label) {
    if (btn && btn.dataset.busy === '1') return undefined;
    const orig = btn ? btn.innerHTML : '';
    if (btn) {
      btn.dataset.busy = '1';
      btn.classList.add('is-busy');
      btn.disabled = true;
      if (label) btn.textContent = label;
    }
    try {
      return await fn();
    } finally {
      if (btn && btn.isConnected) {
        btn.classList.remove('is-busy');
        btn.innerHTML = orig;
        btn.disabled = false;
        delete btn.dataset.busy;
      }
    }
  }

  async function copyText(text, okMessage = 'Disalin ke clipboard.') {
    const value = String(text === null || text === undefined ? '' : text);
    if (!value) { toast('Tidak ada teks untuk disalin.', 'warn'); return false; }
    let ok = false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch (_e) { ok = false; }
    if (!ok) {
      try {
        const ta = document.createElement('textarea');
        ta.value = value;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.left = '-9999px';
        document.body.appendChild(ta);
        ta.select();
        ok = document.execCommand('copy');
        ta.remove();
      } catch (_e) { ok = false; }
    }
    if (ok) toast(okMessage, 'ok', 1900);
    else toast('Browser menolak akses clipboard. Salin manual dari teks.', 'warn', 3200);
    return ok;
  }

  function openPrompt(opts = {}) {
    const dlg = $('#prompt-dialog');
    $('#prompt-title').textContent = opts.title || 'Konfirmasi';
    const msg = $('#prompt-message');
    msg.textContent = opts.message || '';
    msg.hidden = !opts.message;
    const field = $('#prompt-field');
    const input = $('#prompt-input');
    field.hidden = Boolean(opts.noInput);
    $('#prompt-label').textContent = opts.label || 'Input';
    input.type = opts.type || 'text';
    input.value = opts.value || '';
    input.placeholder = opts.placeholder || '';
    input.autocomplete = opts.type === 'password' ? 'current-password' : 'off';
    input.minLength = opts.minLength || 0;
    input.required = Boolean(opts.required);
    $('#prompt-ok').textContent = opts.okLabel || 'Lanjut';
    $('#prompt-ok').className = `btn ${opts.danger ? 'btn--danger' : 'btn--primary'}`;
    dlg.returnValue = '';
    return new Promise((resolve) => {
      S.dialog.promptResolve = resolve;
      if (typeof dlg.showModal === 'function') dlg.showModal();
      else dlg.setAttribute('open', '');
      setTimeout(() => { if (!field.hidden) { input.focus(); input.select(); } else { $('#prompt-ok').focus(); } }, 30);
    });
  }

  function openConfirm(opts = {}) {
    const dlg = $('#confirm-dialog');
    $('#confirm-title').textContent = opts.title || 'Konfirmasi';
    $('#confirm-message').textContent = opts.message || 'Lanjutkan tindakan ini?';
    const ok = $('#confirm-ok');
    ok.textContent = opts.okLabel || 'Hapus';
    ok.className = `btn ${opts.danger === false ? 'btn--primary' : 'btn--danger'}`;
    dlg.returnValue = '';
    return new Promise((resolve) => {
      S.dialog.confirmResolve = resolve;
      if (typeof dlg.showModal === 'function') dlg.showModal();
      else dlg.setAttribute('open', '');
      setTimeout(() => ok.focus(), 30);
    });
  }

  function closeDialog(dlg, value) {
    if (!dlg) return;
    if (typeof dlg.close === 'function' && dlg.open) dlg.close(value || 'cancel');
    else { dlg.removeAttribute('open'); dlg.dispatchEvent(new Event('close')); }
  }

  // ------------------------------------------------------------------------
  // Navigasi & tab
  // ------------------------------------------------------------------------
  const ICONS = {
    dashboard: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><circle cx="12" cy="12" r="1" fill="currentColor" stroke="none"/>',
    scans: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/><path d="M12 12 18 8"/>',
    findings: '<path d="M12 3.5 2.8 20h18.4L12 3.5Z"/><path d="M12 9.5v4.5M12 16.8v.4"/>',
    assets: '<path d="M12 3 3 7.5 12 12l9-4.5L12 3Z"/><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5"/>',
    nik: '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="8.5" cy="11" r="2"/><path d="M5.5 16c.7-1.6 5.3-1.6 6 0M14 10h4M14 14h4"/>',
    recon: '<circle cx="12" cy="12" r="9"/><path d="m15.5 8.5-2 5-5 2 2-5 5-2Z"/>',
    code: '<path d="m8 7-5 5 5 5M16 7l5 5-5 5M14 4l-4 16"/>',
    diff: '<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="18" r="2.5"/><path d="M6 8.5V15a3 3 0 0 0 3 3h6.5M18 15.5V9a3 3 0 0 0-3-3H8.5"/>',
    oob: '<circle cx="12" cy="12" r="2"/><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M4.9 4.9a10 10 0 0 0 0 14.2M19.1 4.9a10 10 0 0 1 0 14.2"/>',
    reports: '<path d="M6 3h8l4 4v14H6V3Z"/><path d="M14 3v4h4M9 12h6M9 16h6"/>',
    templates: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 17.5h7M17.5 14v7"/>',
    utils: '<path d="M14.5 6.5a4 4 0 0 0-5.3 5.3L4 17v3h3l5.2-5.2a4 4 0 0 0 5.3-5.3l-2.6 2.6-2-2 2.6-2.6Z"/>',
    settings: '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2.2"/><circle cx="9" cy="17" r="2.2"/>',
    terminal: '<rect x="2.5" y="4" width="19" height="16" rx="2"/><path d="m6.5 9 3 3-3 3M12.5 15h4.5"/>',
  };

  const TABS = [
    { id: 'dashboard', label: 'Ringkasan', kicker: 'MEJA SURVEI', title: 'Ringkasan' },
    { id: 'scans', label: 'Scan', kicker: 'PELUNCURAN & LOG', title: 'Scan' },
    { id: 'findings', label: 'Temuan', kicker: 'REGISTRI TEMUAN', title: 'Temuan' },
    { id: 'assets', label: 'Aset', kicker: 'INVENTARIS ASET', title: 'Aset' },
    { id: 'nik', label: 'NIK (offline)', kicker: 'OSINT OFFLINE · NIK', title: 'Analisis NIK' },
    { id: 'recon', label: 'Scope & Auth', kicker: 'PAGAR TARGET & KREDENSIAL', title: 'Scope & Auth' },
    { id: 'code', label: 'Kode (SAST)', kicker: 'SAST · SECRET · SCA', title: 'Pemindaian Kode' },
    { id: 'diff', label: 'Diff & Monitor', kicker: 'DIFF & PEMANTAUAN', title: 'Diff & Monitor' },
    { id: 'oob', label: 'OOB', kicker: 'OUT-OF-BAND', title: 'OOB Callback' },
    { id: 'reports', label: 'Laporan', kicker: 'DOKUMEN TEMUAN', title: 'Laporan' },
    { id: 'templates', label: 'Template', kicker: 'PUSTAKA TEMPLATE', title: 'Template YAML' },
    { id: 'utils', label: 'Utilitas', kicker: 'LABORATORIUM UTILITAS', title: 'Utilitas' },
    { id: 'settings', label: 'Pengaturan', kicker: 'PENGATURAN PANEL', title: 'Pengaturan' },
    { id: 'terminal', label: 'Terminal', kicker: 'TERMINAL WEB', title: 'Terminal Web' },
  ];
  const NAV_GROUPS = [
    { label: 'SURVEI', ids: ['dashboard', 'scans', 'findings', 'assets'] },
    { label: 'DATA & INTEL', ids: ['nik', 'recon'] },
    { label: 'KODE & PANTAU', ids: ['code', 'diff', 'oob'] },
    { label: 'DOKUMEN', ids: ['reports', 'templates'] },
    { label: 'MEJA KERJA', ids: ['utils', 'settings', 'terminal'] },
  ];

  function tabInfo(id) {
    return TABS.find((t) => t.id === id) || TABS[0];
  }

  function iconSvg(id) {
    return `<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${ICONS[id] || ''}</svg>`;
  }

  function buildNav() {
    const rail = $('#rail-nav');
    if (rail) {
      rail.innerHTML = NAV_GROUPS.map((group) => (
        `<p class="rail__section">${esc(group.label)}</p>` +
        group.ids.map((id) => {
          const t = tabInfo(id);
          return `<button type="button" class="rail__link" data-tab="${id}">${iconSvg(id)}<span>${esc(t.label)}</span></button>`;
        }).join('')
      )).join('');
    }
    const chip = $('#chip-nav');
    if (chip) {
      chip.innerHTML = TABS.map((t) => `<button type="button" class="chip" data-tab="${t.id}">${esc(t.label)}</button>`).join('');
    }
  }

  function closeRail() {
    const rail = $('#rail');
    if (rail) rail.classList.remove('is-open');
    const scrim = $('#rail-scrim');
    if (scrim) scrim.hidden = true;
    const btn = $('#menu-toggle');
    if (btn) btn.setAttribute('aria-expanded', 'false');
  }

  function openRail() {
    const rail = $('#rail');
    if (rail) rail.classList.add('is-open');
    const scrim = $('#rail-scrim');
    if (scrim) scrim.hidden = false;
    const btn = $('#menu-toggle');
    if (btn) btn.setAttribute('aria-expanded', 'true');
  }

  function parseHash() {
    let raw = location.hash.replace(/^#\/?/, '');
    try { raw = decodeURIComponent(raw); } catch (_e) { /* biarkan */ }
    raw = raw.split('?')[0];
    const parts = raw.split('/').filter(Boolean);
    let tab = parts[0] || 'dashboard';
    if (!TABS.some((t) => t.id === tab)) tab = 'dashboard';
    return { tab, sub: parts[1] || '' };
  }

  function go(tab, sub = '') {
    const target = sub ? `#${tab}/${sub}` : `#${tab}`;
    if (location.hash === target) activateRoute();
    else location.hash = target;
  }

  async function activateRoute() {
    const { tab, sub } = parseHash();
    showTab(tab, sub);
    await loadTab(tab, sub);
  }

  function showTab(tab, sub) {
    const info = tabInfo(tab);
    S.currentTab = tab;
    S.currentSub = sub || '';
    $$('.tab-panel').forEach((p) => p.classList.toggle('is-active', p.dataset.panel === tab));
    $$('.rail__link, .chip').forEach((b) => b.classList.toggle('is-active', b.dataset.tab === tab));
    const kicker = $('#page-kicker');
    const title = $('#page-title');
    if (kicker) kicker.textContent = info.kicker;
    if (title) title.textContent = info.title;
    document.title = `${info.title} · Goods Eye`;
    closeRail();
    if (tab === 'utils') selectUtil(sub || 'encoder', false);
    if (tab === 'settings') selectSettings(sub || 'scan', false);
  }

  async function loadTab(tab, sub) {
    try {
      switch (tab) {
        case 'dashboard': await loadDashboard(); break;
        case 'scans':
          renderLive();
          await loadScans();
          break;
        case 'findings': await loadFindings(); break;
        case 'assets': await loadAssets(); break;
        case 'nik': ensureNikInit(); break;
        case 'recon': await Promise.all([loadScopes(), loadAuthProfiles()]); break;
        case 'code': await loadCodeHistory(); break;
        case 'diff': await Promise.all([loadDiffData(), loadMonitorsAndChannels()]); break;
        case 'oob': await loadOob(); break;
        case 'reports': await loadReports(); break;
        case 'templates': await loadTemplates(); break;
        case 'utils':
          await loadUtilsMeta();
          if ((sub || S.currentSub) === 'payloads') await ensurePayloads();
          break;
        case 'settings': await loadSettings(true); break;
        case 'terminal': await activateTerminal(); break;
        default: break;
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      toast(err.message || 'Gagal memuat data.', 'error');
    }
  }

  // ------------------------------------------------------------------------
  // Bootstrap & chrome
  // ------------------------------------------------------------------------
  function applyUserUI() {
    if (!S.boot) return;
    const u = S.boot.user || {};
    const name = u.username || 'operator';
    const nameEl = $('#user-name');
    if (nameEl) nameEl.textContent = name;
    const av = $('#user-avatar');
    if (av) av.textContent = name.slice(0, 1).toUpperCase();
    const role = $('#user-role');
    if (role) role.textContent = u.totp_enabled ? 'operator · 2FA' : 'operator';
    const cu = $('#cu-username');
    if (cu && !cu.value) cu.value = name;
    const hint = $('#cp-hint');
    if (hint) hint.textContent = `Minimal ${S.boot.password_min_length || 12} karakter, tidak mengandung username.`;
  }

  function setupChrome() {
    buildNav();
    applyUserUI();
    const app = S.boot.app || {};
    const foot = $('#foot-meta');
    if (foot) foot.textContent = `v${app.version || '2'} · ${app.brand_line || 'Developed by Geng'}`;
    const stats = (S.boot.nik && S.boot.nik.regions) || {};
    const rs = $('#nik-region-stats');
    if (rs) rs.textContent = `${stats.provinces || 0} provinsi · ${stats.regencies || 0} kab/kota · ${stats.districts || 0} kecamatan`;
    const disc = $('#nik-disclaimer-text');
    if (disc && S.boot.nik && S.boot.nik.disclaimer) disc.textContent = S.boot.nik.disclaimer;
    const idle = Number((S.boot.terminal && S.boot.terminal.idle_timeout_seconds) || 900);
    const idleEl = $('#term-idle');
    if (idleEl) idleEl.textContent = idle > 0 ? fmtDuration(idle) : 'nonaktif';
    if (S.boot.terminal) {
      S.terminal.mode = S.boot.terminal.full_shell ? 'full' : 'safe';
      applyTermModeUI();
    }
    populateScanProfiles();
    applyScanDefaults();
    const engList = $('#engagement-list');
    if (engList) engList.innerHTML = '';
  }

  function populateScanProfiles() {
    const sel = $('#scan-profile');
    if (!sel) return;
    const online = (S.profiles || []).filter((p) => !p.offline && p.name !== 'nik-scan');
    sel.innerHTML = online.map((p) => `<option value="${esc(p.name)}">${esc(p.label || p.name)} — ${esc(p.name)}</option>`).join('');
    const monSel = $('#mon-profile');
    if (monSel) monSel.innerHTML = online.map((p) => `<option value="${esc(p.name)}">${esc(p.label || p.name)}</option>`).join('');
    updateProfileBrief();
  }

  function updateProfileBrief() {
    const sel = $('#scan-profile');
    const brief = $('#scan-profile-brief');
    if (!sel || !brief) return;
    const prof = (S.profiles || []).find((p) => p.name === sel.value);
    if (!prof) { brief.textContent = 'Pilih profil untuk melihat cakupan tahapan.'; return; }
    const steps = (prof.steps || []).join(' → ');
    brief.textContent = `${prof.description || ''}${steps ? ` Tahapan: ${steps}.` : ''}`;
  }

  function applyScanDefaults() {
    const d = (S.boot && S.boot.scan_defaults) || {};
    const map = {
      'scan-delay': d.delay, 'scan-concurrency': d.concurrency, 'scan-timeout': d.timeout, 'scan-maxreq': d.max_requests,
    };
    Object.entries(map).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el && val !== undefined && val !== null) el.placeholder = String(val);
    });
  }

  // ------------------------------------------------------------------------
  // WebSocket global job
  // ------------------------------------------------------------------------
  function setLiveFromList(list) {
    S.live.clear();
    (list || []).forEach((job) => {
      if (!job || job.id === undefined) return;
      const status = job.status || 'running';
      if (status === 'queued' || status === 'running') {
        S.live.set(Number(job.id), Object.assign({}, S.live.get(Number(job.id)) || {}, job, { status }));
        S.jobsKnown.set(Number(job.id), Object.assign({}, S.live.get(Number(job.id))));
      }
    });
    renderLive();
  }

  function mergeLiveScan(scan) {
    if (!scan || scan.id === undefined) return;
    const id = Number(scan.id);
    const status = scan.status || (scan.live ? 'running' : 'done');
    if (status === 'queued' || status === 'running') {
      S.live.set(id, Object.assign({}, S.live.get(id) || {}, scan, { id, status }));
      S.jobsKnown.set(id, Object.assign({}, S.live.get(id)));
    } else {
      S.live.delete(id);
    }
    renderLive();
  }

  async function fetchScanLite(id) {
    try {
      const data = await api(`/api/scans/${id}`);
      if (data && data.scan) {
        S.jobsKnown.set(Number(id), data.scan);
        if ((data.scan.status === 'queued' || data.scan.status === 'running') && S.live.has(Number(id))) {
          S.live.set(Number(id), Object.assign({}, S.live.get(Number(id)), data.scan));
          renderLive();
        } else if ((data.scan.status === 'queued' || data.scan.status === 'running')) {
          mergeLiveScan(data.scan);
        }
      }
    } catch (_e) { /* diabaikan; events berikutnya akan membawa status */ }
  }

  function liveItemHtml(job) {
    const id = Number(job.id);
    const status = normStatus(job.status);
    const profile = job.profile || '—';
    const target = job.target || `Scan #${id}`;
    const counts = `temuan ${intOr(job.findings_count, 0)} · aset ${intOr(job.assets_count, 0)}`;
    return `<button type="button" class="live-item live-item--btn" data-act="open-scan" data-id="${id}" title="Buka detail scan #${id}">
      <span class="live-item__dot live-item__dot--${status}"></span>
      <span class="live-item__body">
        <span class="live-item__title">#${id} · ${esc(target)}</span>
        <span class="live-item__sub">${esc(profile)} · ${esc(counts)}</span>
      </span>
      <span class="live-item__meta">${esc(status)}</span>
    </button>`;
  }

  function renderLive() {
    const jobs = Array.from(S.live.values()).sort((a, b) => Number(b.id) - Number(a.id));
    const count = jobs.length;
    const html = count
      ? jobs.map(liveItemHtml).join('')
      : '<p class="empty-note">Tidak ada scan yang sedang berjalan atau mengantre.</p>';
    const dash = $('#dash-live');
    if (dash) dash.innerHTML = html;
    const active = $('#scan-active');
    if (active) active.innerHTML = html;
    const dc = $('#dash-live-count');
    if (dc) dc.textContent = String(count);
    const ac = $('#scan-active-count');
    if (ac) ac.textContent = String(count);
    const pill = $('#live-pill');
    const pillText = $('#live-pill-text');
    if (pill) pill.hidden = count === 0;
    if (pillText) pillText.textContent = `${count} scan aktif`;
  }

  function scheduleRefreshLive() {
    if (!S.live.size) return;
    refreshLiveFromServer();
  }

  async function refreshLiveFromServer() {
    try {
      const data = await api('/api/scans?limit=50');
      const live = (data.scans || []).filter((s) => s.live || s.status === 'queued' || s.status === 'running');
      // pertahankan info lokal yang sudah dikenal agar tidak berkedip
      const merged = live.map((s) => Object.assign({}, S.jobsKnown.get(Number(s.id)) || {}, s));
      merged.forEach((s) => S.jobsKnown.set(Number(s.id), Object.assign({}, S.jobsKnown.get(Number(s.id)) || {}, s)));
      S.live.clear();
      merged.forEach((s) => S.live.set(Number(s.id), s));
      renderLive();
    } catch (_e) { /* diabaikan */ }
  }

  function connectJobsWS() {
    if (S.loggingOut || S.pageUnloading) return;
    if (S.jobsWs && (S.jobsWs.readyState === 0 || S.jobsWs.readyState === 1)) return;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws;
    try { ws = new WebSocket(`${proto}//${location.host}/ws/jobs`); } catch (_e) { scheduleJobsReconnect(); return; }
    S.jobsWs = ws;
    ws.onopen = () => {
      if (S.jobsWs !== ws) return;
      const isReconnect = S.jobsWsRetry > 0;
      S.jobsWsRetry = 0;
      clearInterval(S.jobsPing);
      S.jobsPing = setInterval(() => {
        if (ws.readyState === 1) { try { ws.send(JSON.stringify({ type: 'ping' })); } catch (_e) { /* */ } }
      }, 25000);
      if (isReconnect) refreshLiveFromServer();
    };
    ws.onmessage = (ev) => {
      if (S.jobsWs !== ws) return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_e) { return; }
      if (msg && msg.type) handleJobEvent(msg);
    };
    ws.onerror = () => { /* onclose menangani reconnect */ };
    ws.onclose = (ev) => {
      if (S.jobsWs !== ws) return;
      clearInterval(S.jobsPing);
      S.jobsPing = null;
      S.jobsWs = null;
      if (S.loggingOut || S.pageUnloading) return;
      if (ev && (ev.code === 4401 || ev.code === 4403)) {
        if (ev.code === 4401) redirectLogin();
        return;
      }
      scheduleJobsReconnect();
    };
  }

  function scheduleJobsReconnect() {
    if (S.jobsWsTimer || S.loggingOut || S.pageUnloading) return;
    S.jobsWsRetry = Math.min(S.jobsWsRetry + 1, 12);
    const delay = Math.min(30000, 1000 * Math.pow(1.6, S.jobsWsRetry));
    S.jobsWsTimer = setTimeout(() => {
      S.jobsWsTimer = null;
      connectJobsWS();
    }, delay);
  }

  let liveRefreshDebounce = null;
  function debounceLiveRefresh(delay = 300) {
    clearTimeout(liveRefreshDebounce);
    liveRefreshDebounce = setTimeout(() => {
      if (S.currentTab === 'dashboard') loadDashboard().catch(() => {});
      else if (S.currentTab === 'scans' && S.scans.offset === 0) loadScans().catch(() => {});
    }, delay);
  }

  function handleJobEvent(msg) {
    const id = Number(msg.scan_id || (msg.job && msg.job.id) || 0);
    switch (msg.type) {
      case 'hello':
        S.jobsKnown.clear();
        setLiveFromList(Array.isArray(msg.jobs) ? msg.jobs : []);
        if (S.currentTab === 'scans') renderLive();
        break;
      case 'status': {
        if (!id) break;
        const cur = S.live.get(id) || S.jobsKnown.get(id) || { id };
        const next = Object.assign({}, cur, {
          id, status: msg.status || cur.status || 'queued',
          profile: msg.profile || cur.profile || '',
          target: msg.target || cur.target || '',
        });
        S.jobsKnown.set(id, next);
        if (next.status === 'queued' || next.status === 'running') {
          S.live.set(id, next);
          renderLive();
          if (!next.target || !next.profile) fetchScanLite(id);
        } else {
          S.live.delete(id);
          renderLive();
        }
        if (id && S.modal && S.modal.id === id) {
          refreshScanModal({ silent: true }).catch(() => {});
        }
        break;
      }
      case 'log': {
        if (S.modal && S.modal.id === id) {
          S.modal.logs.push(String(msg.line || ''));
          if (S.modal.logs.length > 3000) S.modal.logs.splice(0, S.modal.logs.length - 3000);
          if (S.modal.tab === 'logs') appendModalLog(msg.line || '');
          S.modal.dirtyLogs = S.modal.tab !== 'logs';
        }
        break;
      }
      case 'finding': {
        if (S.modal && S.modal.id === id) {
          S.modal.dirtyFindings = true;
          const f = msg.finding || {};
          const cur = S.modal.scan || {};
          cur.findings_count = Math.max(intOr(cur.findings_count, 0) + 1, intOr(cur.findings_count, 0));
          if (!S.modal.findings.some((x) => x.name === f.name && x.target === f.target)) {
            // simpan sebagai temuan sementara; modal akan dimuat ulang saat selesai/dibuka tabnya
            S.modal.pending = (S.modal.pending || 0) + 1;
          }
        }
        break;
      }
      case 'asset': {
        if (S.modal && S.modal.id === id) S.modal.dirtyAssets = true;
        break;
      }
      case 'done': {
        if (!id) break;
        S.live.delete(id);
        const known = S.jobsKnown.get(id) || {};
        known.status = msg.status || 'done';
        S.jobsKnown.set(id, known);
        renderLive();
        const status = normStatus(msg.status);
        if (status === 'failed') toast(`Scan #${id} gagal${msg.error ? `: ${msg.error}` : '.'}`, 'error', 6500);
        else if (status === 'cancelled') toast(`Scan #${id} dibatalkan.`, 'warn');
        else toast(`Scan #${id} selesai · ${intOr(msg.findings_count, 0)} temuan, ${intOr(msg.assets_count, 0)} aset.`, 'ok');
        if (S.modal && S.modal.id === id) refreshScanModal({ silent: true }).catch(() => {});
        if (S.currentTab === 'dashboard') loadDashboard().catch(() => {});
        else if (S.currentTab === 'scans') loadScans().catch(() => {});
        else if (S.currentTab === 'findings') loadFindings().catch(() => {});
        else if (S.currentTab === 'assets') loadAssets().catch(() => {});
        break;
      }
      case 'error': {
        if (msg.message) toast(String(msg.message), 'warn');
        break;
      }
      default: break;
    }
  }

  // ------------------------------------------------------------------------
  // Komponen bersama: badge, finding, pager, KV
  // ------------------------------------------------------------------------
  function sevBadge(sev) {
    const s = normSev(sev);
    return `<span class="sev-badge sev-badge--${s}">${esc(SEV_LABEL[s] || s)}</span>`;
  }

  function statusTag(status) {
    const s = normStatus(status);
    return `<span class="status status--${s}">${esc(s)}</span>`;
  }

  function profilePill(profile) {
    return `<span class="pill pill--profile">${esc(profile || '—')}</span>`;
  }

  function findingCard(f) {
    if (!f) return '';
    const sev = normSev(f.severity);
    const conf = f.confidence || '—';
    const parts = [];
    if (f.cwe) parts.push(`<dt>CWE</dt><dd>${esc(f.cwe)}</dd>`);
    if (f.cvss !== null && f.cvss !== undefined && f.cvss !== '') parts.push(`<dt>CVSS</dt><dd>${esc(f.cvss)}</dd>`);
    if (f.module) parts.push(`<dt>Modul</dt><dd>${esc(f.module)}</dd>`);
    if (f.target) parts.push(`<dt>Target</dt><dd class="wrap-any">${esc(f.target)}</dd>`);
    if (f.scan_id) parts.push(`<dt>Scan</dt><dd>#${esc(f.scan_id)}</dd>`);
    if (f.created_at) parts.push(`<dt>Waktu</dt><dd>${esc(fmtFull(f.created_at))}</dd>`);
    if (f.evidence) parts.push(`<dt>Evidence</dt><dd><pre class="pre-evidence">${esc(String(f.evidence).slice(0, 12000))}</pre></dd>`);
    if (f.remediation) parts.push(`<dt>Remediasi</dt><dd>${esc(f.remediation)}</dd>`);
    const targetMeta = f.target ? ` · ${String(f.target).slice(0, 90)}` : '';
    return `<article class="finding finding--${sev}" data-finding-id="${esc(f.id || '')}">
      <button type="button" class="finding__summary" data-act="toggle-finding" aria-expanded="false">
        ${sevBadge(sev)}
        <span class="finding__body">
          <span class="finding__title">${esc(f.name || 'Tanpa nama')}</span>
          <span class="finding__meta">${esc(f.module || 'modul')}${f.scan_id ? ` · scan #${esc(f.scan_id)}` : ''}${esc(targetMeta)}</span>
        </span>
        <span class="finding__side">
          <span class="conf-badge">conf ${esc(conf)}</span>
          <span class="finding__chev" aria-hidden="true">▸</span>
        </span>
      </button>
      <div class="finding__detail">
        <dl class="finding__grid">
          ${parts.join('') || '<dt>Detail</dt><dd>—</dd>'}
        </dl>
      </div>
    </article>`;
  }

  function renderPager(el, total, limit, offset, listName) {
    if (!el) return;
    if (!total || total <= limit) { el.innerHTML = ''; return; }
    const pages = Math.max(1, Math.ceil(total / limit));
    const page = Math.min(pages, Math.floor(offset / limit) + 1);
    const prev = Math.max(0, offset - limit);
    const next = Math.min((pages - 1) * limit, offset + limit);
    el.innerHTML = `
      <button type="button" class="btn btn--ghost btn--xs" data-act="page" data-list="${esc(listName)}" data-offset="${prev}" ${page <= 1 ? 'disabled' : ''}>‹ Sebelumnya</button>
      <span>Hal ${page} / ${pages} · ${total} item</span>
      <button type="button" class="btn btn--ghost btn--xs" data-act="page" data-list="${esc(listName)}" data-offset="${next}" ${page >= pages ? 'disabled' : ''}>Berikutnya ›</button>`;
  }

  function renderKvRows(container, rows) {
    if (!container) return;
    if (!rows || !rows.length) { container.innerHTML = '<p class="empty-note">Tidak ada hasil.</p>'; return; }
    container.innerHTML = rows.map((row) => {
      const ok = row.ok !== false;
      const value = ok ? (row.value === undefined || row.value === null ? '' : String(row.value)) : String(row.error || row.value || 'Gagal');
      const copy = ok && value && row.copy !== false
        ? `<button type="button" class="kv-copy" data-act="copy" data-copy="${esc(value)}">Salin</button>` : '';
      return `<div class="kv-row ${ok ? '' : 'kv-row--err'}">
        <span class="kv-row__key">${esc(row.label || row.key || '')}</span>
        <span class="kv-row__val">${esc(value || '—')}</span>${copy}
      </div>`;
    }).join('');
  }

  function kvCells(items) {
    return `<div class="kv-grid">${items.map((it) => (
      `<div class="kv-cell"><span class="kv-cell__label">${esc(it.label)}</span><span class="kv-cell__value ${it.mono ? 'mono' : ''}">${esc(it.value === null || it.value === undefined || it.value === '' ? '—' : it.value)}</span></div>`
    )).join('')}</div>`;
  }

  // ------------------------------------------------------------------------
  // Dashboard
  // ------------------------------------------------------------------------
  function ensureDashBindings() {
    if (ensureDashBindings.done) return;
    ensureDashBindings.done = true;
    const arcs = $('#iris-arcs');
    if (arcs) {
      let html = '<circle cx="180" cy="180" r="132" fill="none" stroke="rgba(239,231,211,0.08)" stroke-width="12"/>';
      arcs.innerHTML = html;
    }
  }

  function renderIrisTicks() {
    const ticks = $('#iris-ticks');
    if (!ticks) return;
    ticks.innerHTML = '';
    for (let i = 0; i < 72; i += 1) {
      const major = i % 9 === 0;
      const angle = (i * 5 - 90) * Math.PI / 180;
      const r1 = major ? 137 : 142;
      const r2 = 153;
      const line = document.createElementNS(SVG_NS, 'line');
      line.setAttribute('x1', (180 + Math.cos(angle) * r1).toFixed(2));
      line.setAttribute('y1', (180 + Math.sin(angle) * r1).toFixed(2));
      line.setAttribute('x2', (180 + Math.cos(angle) * r2).toFixed(2));
      line.setAttribute('y2', (180 + Math.sin(angle) * r2).toFixed(2));
      line.setAttribute('opacity', major ? '0.85' : '0.34');
      ticks.appendChild(line);
    }
  }

  function renderIris(bySev) {
    ensureDashBindings();
    const arcs = $('#iris-arcs');
    const legend = $('#iris-legend');
    const totalEl = $('#iris-total');
    const note = $('#iris-note');
    const updated = $('#iris-updated');
    const counts = {};
    SEVS.forEach((s) => { counts[s] = Math.max(0, intOr(bySev && bySev[s], 0)); });
    const total = SEVS.reduce((sum, s) => sum + counts[s], 0);
    if (totalEl) totalEl.textContent = String(total);
    if (updated) updated.textContent = `Diperbarui ${fmtClock()}`;
    if (arcs) {
      arcs.innerHTML = '';
      const base = document.createElementNS(SVG_NS, 'circle');
      base.setAttribute('cx', '180'); base.setAttribute('cy', '180'); base.setAttribute('r', '132');
      base.setAttribute('fill', 'none'); base.setAttribute('stroke', 'rgba(239,231,211,0.08)'); base.setAttribute('stroke-width', '12');
      arcs.appendChild(base);
      const active = SEVS.filter((s) => counts[s] > 0);
      if (total > 0) {
        const R = 132;
        const C = 2 * Math.PI * R;
        const gapFrac = active.length > 1 ? 0.012 : 0;
        let cursor = 0;
        active.forEach((sev) => {
          const frac = counts[sev] / total;
          const arcLen = Math.max(frac - gapFrac, 0.006);
          const circle = document.createElementNS(SVG_NS, 'circle');
          circle.setAttribute('cx', '180'); circle.setAttribute('cy', '180'); circle.setAttribute('r', String(R));
          circle.setAttribute('fill', 'none');
          circle.setAttribute('stroke', SEV_COLORS[sev]);
          circle.setAttribute('stroke-width', '12');
          circle.setAttribute('stroke-dasharray', `${(arcLen * C).toFixed(2)} ${(C * 2).toFixed(2)}`);
          circle.setAttribute('stroke-dashoffset', `${(-(cursor + gapFrac / 2) * C).toFixed(2)}`);
          circle.setAttribute('transform', 'rotate(-90 180 180)');
          circle.setAttribute('data-sev', sev);
          const title = document.createElementNS(SVG_NS, 'title');
          title.textContent = `${sev}: ${counts[sev]} temuan (${(frac * 100).toFixed(1)}%)`;
          circle.appendChild(title);
          arcs.appendChild(circle);
          cursor += frac;
        });
      }
    }
    if (legend) {
      legend.innerHTML = SEVS.map((sev) => {
        const n = counts[sev];
        return `<button type="button" class="iris-legend__item ${n === 0 ? 'is-zero' : ''}" data-act="show-severity" data-sev="${sev}" title="Lihat temuan ${esc(sev)}">
          <span class="iris-legend__swatch" style="background:${SEV_COLORS[sev]}"></span>
          <span>${esc(sev)}</span><strong>${n}</strong>
        </button>`;
      }).join('');
    }
    if (note) {
      if (!total) note.textContent = 'Belum ada temuan tercatat. Plotter menunggu sinyal dari scan pertama.';
      else {
        const top = SEVS.filter((s) => counts[s] > 0).sort((a, b) => counts[b] - counts[a])[0];
        const pct = Math.round((counts[top] / total) * 100);
        note.textContent = `${total} temuan terpetakan; konsentrasi terbesar pada tingkat ${top} (${counts[top]} temuan · ${pct}%). Klik legenda untuk menyaring registri temuan.`;
      }
    }
  }

  function renderMetrics(stats) {
    const host = $('#dash-metrics');
    if (!host) return;
    const byStatus = stats.by_status || {};
    const bySev = stats.by_severity || {};
    const kinds = stats.asset_kinds || [];
    const cards = [
      { label: 'Total scan', value: stats.scans || 0, sub: `${byStatus.done || 0} selesai · ${byStatus.failed || 0} gagal`, tone: 'brass' },
      { label: 'Total temuan', value: stats.findings || 0, sub: `${(bySev.critical || 0) + (bySev.high || 0)} critical/high · ${bySev.medium || 0} medium`, tone: (bySev.critical || 0) > 0 ? 'critical' : 'high' },
      { label: 'Aset terpetakan', value: stats.assets || 0, sub: kinds.length ? `${kinds[0].kind} · ${kinds[0].count}` : 'belum ada aset', tone: 'aqua' },
      { label: 'Sedang aktif', value: stats.active || 0, sub: `${byStatus.running || 0} berjalan · ${byStatus.queued || 0} antre`, tone: 'info' },
    ];
    host.innerHTML = cards.map((c) => `<div class="metric metric--${c.tone}">
      <span class="metric__label">${esc(c.label)}</span>
      <span class="metric__value">${esc(c.value)}</span>
      <span class="metric__sub">${esc(c.sub)}</span>
    </div>`).join('');
  }

  function renderRecentScans(scans) {
    const host = $('#dash-recent-scans');
    if (!host) return;
    if (!scans || !scans.length) {
      host.innerHTML = '<p class="empty-note">Belum ada scan. Buka tab Scan untuk meluncurkan survei pertama.</p>';
      return;
    }
    host.innerHTML = `<table class="data-table">
      <thead><tr><th>#</th><th>Target</th><th>Profil</th><th>Status</th><th>Temuan</th><th>Waktu</th></tr></thead>
      <tbody>${scans.map((s) => `<tr class="is-clickable" data-act="open-scan" data-id="${esc(s.id)}">
        <td class="cell-mono">#${esc(s.id)}</td>
        <td class="cell-target"><span class="cell-strong wrap-any">${esc(s.target || '—')}</span>${s.engagement ? `<span class="cell-sub">${esc(s.engagement)}</span>` : ''}</td>
        <td>${profilePill(s.profile)}</td>
        <td>${statusTag(s.status)}</td>
        <td class="cell-mono">${esc(intOr(s.findings_count, 0))}</td>
        <td class="cell-dim nowrap">${esc(fmtWhen(s.created_at))}</td>
      </tr>`).join('')}</tbody></table>`;
  }

  function renderRecentFindings(findings) {
    const host = $('#dash-recent-findings');
    if (!host) return;
    if (!findings || !findings.length) {
      host.innerHTML = '<p class="empty-note">Belum ada temuan tercatat.</p>';
      return;
    }
    host.innerHTML = findings.map(findingCard).join('');
  }

  function schedulerSummary(sched) {
    if (!sched) return 'Status scheduler tidak tersedia.';
    if (sched.running) {
      return `Scheduler aktif · interval ${Math.round(Number(sched.interval) || 0)} dtk · ${intOr(sched.ticks, 0)} tick`;
    }
    return 'Scheduler latar tidak berjalan di proses ini.';
  }

  function renderSchedulerBox(sched) {
    const host = $('#dash-scheduler');
    if (!host) return;
    const results = Array.isArray(sched && sched.last_results) ? sched.last_results : [];
    const rows = [];
    rows.push(`<div class="sched-row">
      <div class="sched-row__main"><strong>${sched && sched.running ? '● Scheduler aktif' : '○ Scheduler diam'}</strong><span>Interval ${esc(Math.round(Number(sched && sched.interval) || 0))} dtk${sched && sched.last_error ? ` · error: ${esc(String(sched.last_error).slice(0, 80))}` : ''}</span></div>
      <span class="sched-row__time">${sched && sched.last_tick ? `tick ${esc(fmtWhen(sched.last_tick))}` : 'belum ada tick'}</span>
    </div>`);
    if (results.length) {
      results.slice(0, 3).forEach((r) => {
        const text = r.error ? `error: ${String(r.error).slice(0, 60)}` : `${intOr(r.findings_alerted, 0)} alert · ${intOr(r.diff_changes, 0)} perubahan`;
        rows.push(`<div class="sched-row">
          <div class="sched-row__main"><strong>Monitor #${esc(r.monitor_id || '—')}</strong><span>${esc(r.engagement || '—')} · ${esc(text)}</span></div>
          <span class="sched-row__time">${esc(r.scan_id ? `scan #${r.scan_id}` : (r.status || ''))}</span>
        </div>`);
      });
    } else {
      rows.push('<p class="panel__note">Belum ada eksekusi monitor. Atur monitor di tab Diff &amp; Monitor.</p>');
    }
    host.innerHTML = rows.join('');
  }

  async function loadDashboard() {
    const data = await api('/api/dashboard');
    const stats = data.stats || {};
    renderIris(stats.by_severity || {});
    renderMetrics(stats);
    renderRecentScans(data.recent_scans || []);
    renderRecentFindings((data.recent_findings || []).slice(0, 6));
    renderSchedulerBox(data.scheduler);
    // gabungkan scan live tanpa menghapus scan yang baru saja disubmit dan belum muncul di respons
    const incoming = (data.live || []).map((s) => Object.assign({}, S.jobsKnown.get(Number(s.id)) || {}, s));
    const merged = new Map();
    incoming.forEach((s) => merged.set(Number(s.id), s));
    S.live.forEach((val, key) => {
      if (!merged.has(key) && (val.status === 'queued' || val.status === 'running')) {
        // hanya pertahankan jika belum selesai; event done akan menghapus
        merged.set(key, val);
      }
    });
    S.live = merged;
    incoming.forEach((s) => S.jobsKnown.set(Number(s.id), Object.assign({}, S.jobsKnown.get(Number(s.id)) || {}, s)));
    renderLive();
  }

  // ------------------------------------------------------------------------
  // Scan: daftar, form, modal detail
  // ------------------------------------------------------------------------
  function scanRowHtml(s) {
    const id = intOr(s.id, 0);
    const status = normStatus(s.status);
    const live = status === 'queued' || status === 'running';
    return `<tr>
      <td class="cell-mono">#${id}</td>
      <td class="cell-target"><button type="button" class="linklike wrap-any" data-act="open-scan" data-id="${id}">${esc(s.target || '—')}</button>${s.engagement ? `<span class="cell-sub">${esc(s.engagement)}</span>` : ''}</td>
      <td>${profilePill(s.profile)}</td>
      <td>${statusTag(status)}</td>
      <td class="cell-mono">${intOr(s.findings_count, 0)}</td>
      <td class="cell-mono">${intOr(s.assets_count, 0)}</td>
      <td class="cell-dim nowrap">${esc(fmtWhen(s.created_at))}</td>
      <td class="cell-actions">
        <button type="button" class="btn btn--ghost btn--xs" data-act="open-scan" data-id="${id}">Detail</button>
        ${live ? `<button type="button" class="btn btn--danger-ghost btn--xs" data-act="cancel-scan" data-id="${id}">Batalkan</button>` : ''}
      </td>
    </tr>`;
  }

  function renderScans() {
    const host = $('#scan-history');
    if (!host) return;
    const st = S.scans;
    if (!st.items.length) {
      host.innerHTML = `<p class="empty-note">${st.q || st.status ? 'Tidak ada scan yang cocok dengan filter.' : 'Belum ada scan tercatat. Luncurkan scan pertama dari formulir di atas.'}</p>`;
    } else {
      host.innerHTML = `<table class="data-table">
        <thead><tr><th>#</th><th>Target</th><th>Profil</th><th>Status</th><th>Temuan</th><th>Aset</th><th>Waktu</th><th></th></tr></thead>
        <tbody>${st.items.map(scanRowHtml).join('')}</tbody>
      </table>`;
    }
    renderPager($('#scan-pager'), st.total, st.limit, st.offset, 'scans');
  }

  async function loadScans() {
    const st = S.scans;
    const qs = new URLSearchParams();
    qs.set('limit', String(st.limit));
    qs.set('offset', String(st.offset));
    if (st.status) qs.set('status', st.status);
    if (st.q) qs.set('q', st.q);
    const data = await api(`/api/scans?${qs.toString()}`);
    st.items = data.scans || [];
    st.total = intOr(data.total, 0);
    if (!st.items.length && st.offset > 0 && st.total > 0) {
      st.offset = Math.max(0, Math.floor((st.total - 1) / st.limit) * st.limit);
      return loadScans();
    }
    (st.items || []).forEach((s) => {
      if (s.live) S.jobsKnown.set(Number(s.id), Object.assign({}, S.jobsKnown.get(Number(s.id)) || {}, s));
    });
    renderScans();
    // lengkapi datalist engagement tanpa mengganggu tab lain
    try {
      const sc = await api('/api/scopes');
      applyEngagementLists(sc.engagements || []);
    } catch (_e) { /* diabaikan */ }
  }

  async function onScanSubmit(ev) {
    ev.preventDefault();
    const btn = $('#scan-submit');
    const profile = $('#scan-profile').value;
    const target = $('#scan-target').value.trim();
    if (!profile) { toast('Pilih profil scan terlebih dahulu.', 'warn'); return; }
    if (!target) { toast('Target wajib diisi.', 'warn'); $('#scan-target').focus(); return; }
    const body = { profile, target };
    const engagement = $('#scan-engagement').value.trim();
    if (engagement) body.engagement = engagement;
    const scope = $('#scan-scope').value.trim();
    if (scope) body.scope = scope;
    const auth = $('#scan-auth').value;
    if (auth) body.auth_profile = auth;
    [['scan-delay', 'delay'], ['scan-concurrency', 'concurrency'], ['scan-timeout', 'timeout'], ['scan-maxreq', 'max_requests']].forEach(([id, key]) => {
      const v = numOrNull($(`#${id}`).value);
      if (v !== null) body[key] = v;
    });
    body.allow_intrusive = $('#scan-intrusive').checked;
    body.blind = $('#scan-blind').checked;
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/scans', { method: 'POST', body });
        const id = intOr(data.id, 0);
        mergeLiveScan(Object.assign({}, data.scan || {}, { id, status: 'queued', profile, target }));
        toast(`Scan #${id} masuk antrean.`, 'ok');
        $('#scan-target').value = '';
        S.scans.offset = 0;
        await loadScans();
      } catch (err) {
        toast(err.message || 'Gagal memulai scan.', 'error', 6500);
      }
    });
  }

  async function cancelScan(id) {
    const ok = await openConfirm({
      title: 'Batalkan scan',
      message: `Batalkan scan #${id}? Proses yang sedang berjalan akan dihentikan dan temuan parsial tetap tersimpan.`,
      okLabel: 'Batalkan scan',
    });
    if (!ok) return;
    try {
      await api(`/api/scans/${id}/cancel`, { method: 'POST', body: {} });
      toast(`Sinyal batal dikirim untuk scan #${id}.`, 'warn');
      if (S.modal && Number(S.modal.id) === Number(id)) refreshScanModal({ silent: true }).catch(() => {});
      if (S.currentTab === 'scans') loadScans().catch(() => {});
      if (S.currentTab === 'dashboard') loadDashboard().catch(() => {});
    } catch (err) {
      toast(err.message || 'Gagal membatalkan scan.', 'error');
    }
  }

  function assetMetaSummary(meta) {
    if (!meta || typeof meta !== 'object') return '—';
    const keys = Object.keys(meta);
    if (!keys.length) return '—';
    const text = keys.slice(0, 5).map((k) => {
      const v = meta[k];
      const sv = (v !== null && typeof v === 'object') ? JSON.stringify(v) : String(v === null || v === undefined ? '' : v);
      return `${k}=${sv}`;
    }).join(' · ');
    return text.length > 180 ? `${text.slice(0, 177)}…` : text;
  }

  function scanTabButtons(m) {
    const tabs = [
      { id: 'overview', label: 'Ringkasan' },
      { id: 'logs', label: `Log${Array.isArray(m.logs) && m.logs.length ? ` (${m.logs.length})` : ''}` },
      { id: 'findings', label: `Temuan (${Array.isArray(m.findings) ? m.findings.length : 0})` },
      { id: 'assets', label: `Aset (${Array.isArray(m.assets) ? m.assets.length : 0})` },
    ];
    if (m.scan && m.scan.has_nik_result) tabs.push({ id: 'nik', label: 'Hasil NIK' });
    return tabs.map((t) => `<button type="button" class="modal-tab ${m.tab === t.id ? 'is-active' : ''}" data-act="scan-tab" data-tab="${t.id}" role="tab" aria-selected="${m.tab === t.id ? 'true' : 'false'}">${esc(t.label)}</button>`).join('');
  }

  function scanOverviewPane(m) {
    const scan = m.scan || {};
    const status = normStatus(scan.status);
    const live = status === 'queued' || status === 'running';
    const id = intOr(scan.id, m.id);
    const opts = (scan.options && typeof scan.options === 'object') ? scan.options : {};
    const optKeys = Object.keys(opts).filter((k) => k !== 'source');
    const items = [
      { label: 'Status', value: status },
      { label: 'Profil', value: scan.profile || '—', mono: true },
      { label: 'Engagement', value: scan.engagement || '—' },
      { label: 'Dibuat', value: fmtFull(scan.created_at) },
      { label: 'Mulai', value: scan.started_at ? fmtFull(scan.started_at) : '—' },
      { label: 'Selesai', value: scan.finished_at ? fmtFull(scan.finished_at) : '—' },
      { label: 'Durasi', value: durBetween(scan.started_at || scan.created_at, scan.finished_at) },
      { label: 'Temuan', value: intOr(scan.findings_count, 0), mono: true },
      { label: 'Aset', value: intOr(scan.assets_count, 0), mono: true },
    ];
    const actions = [];
    actions.push(`<button type="button" class="btn btn--secondary btn--sm" data-act="scan-report" data-id="${id}">Buat laporan scan</button>`);
    if (scan.has_nik_result) actions.push(`<button type="button" class="btn btn--secondary btn--sm" data-act="scan-tab" data-tab="nik">Lihat hasil NIK</button>`);
    if (live) actions.push(`<button type="button" class="btn btn--danger-ghost btn--sm" data-act="cancel-scan" data-id="${id}">Batalkan scan</button>`);
    const err = scan.error ? `<div class="raw-block"><h3>Error</h3><pre class="pre-raw">${esc(String(scan.error))}</pre></div>` : '';
    const optBlock = optKeys.length
      ? `<div class="raw-block"><h3>Opsi scan</h3><pre class="pre-raw">${esc(safeJson(opts, 2))}</pre></div>`
      : '';
    const progress = live ? '<div class="scan-progress"><div class="scan-progress__bar"></div></div>' : '';
    return `<div class="scan-detail">
      <div class="scan-detail__top">${statusTag(status)}${profilePill(scan.profile)}<span class="scan-detail__target">${esc(scan.target || '—')}</span></div>
      ${progress}
      ${kvCells(items)}
      <div class="detail-actions">${actions.join('')}</div>
      ${err}${optBlock}
    </div>`;
  }

  function scanFindingsPane(m) {
    if (!m.loaded.findings) return '<p class="empty-note">Memuat temuan…</p>';
    if (!m.findings.length) return '<p class="empty-note">Tidak ada temuan pada scan ini.</p>';
    return `<div class="finding-stack">${m.findings.map(findingCard).join('')}</div>`;
  }

  function scanAssetsPane(m) {
    if (!m.loaded.assets) return '<p class="empty-note">Memuat aset…</p>';
    if (!m.assets.length) return '<p class="empty-note">Tidak ada aset yang dipetakan pada scan ini.</p>';
    const rows = m.assets.map((a) => `<tr>
      <td><span class="pill">${esc(a.kind || 'asset')}</span></td>
      <td class="cell-mono wrap-any">${esc(a.value || '—')}</td>
      <td class="cell-dim wrap-any" title="${esc(assetMetaSummary(a.meta || {}))}">${esc(assetMetaSummary(a.meta || {}))}</td>
      <td class="cell-dim nowrap">${esc(fmtWhen(a.created_at))}</td>
    </tr>`).join('');
    return `<div class="table-wrap"><table class="data-table">
      <thead><tr><th>Jenis</th><th>Nilai</th><th>Metadata</th><th>Waktu</th></tr></thead>
      <tbody>${rows}</tbody>
    </table></div>`;
  }

  function scanLogsPane(m) {
    if (!m.loaded.logs) return '<p class="empty-note">Memuat log…</p>';
    const status = normStatus(m.scan && m.scan.status);
    const live = status === 'queued' || status === 'running';
    if (!m.logs.length && !live) {
      return '<p class="empty-note">Log tidak tersedia untuk scan ini (proses sudah berakhir atau server dimulai ulang).</p>';
    }
    return `<pre class="log-view" id="scan-log-view">${esc(m.logs.join('\n'))}</pre>`;
  }

  function scanNikPane(m) {
    const batch = m.scan && m.scan.nik_result;
    const id = intOr(m.scan && m.scan.id, m.id);
    if (!batch || !Array.isArray(batch.results)) return '<p class="empty-note">Hasil NIK tidak tersedia.</p>';
    return `<div class="scan-detail">
      ${nikSummaryHtml(batch)}
      ${nikProvinceHtml(batch)}
      ${nikResultsHtml(batch)}
      <div class="detail-actions">
        <button type="button" class="btn btn--secondary btn--sm" data-act="nik-scan-export" data-format="csv" data-scan="${id}">Ekspor CSV</button>
        <button type="button" class="btn btn--ghost btn--sm" data-act="nik-scan-export" data-format="json" data-scan="${id}">Ekspor JSON</button>
      </div>
    </div>`;
  }

  function renderScanModal() {
    const m = S.modal;
    const body = $('#scan-dialog-body');
    if (!m || !body) return;
    if (!m.scan) return;
    const scan = m.scan;
    const id = intOr(scan.id, m.id);
    const kicker = $('#scan-dialog-kicker');
    const title = $('#scan-dialog-title');
    if (kicker) kicker.textContent = `DETAIL SCAN #${id} · ${String(scan.profile || '').toUpperCase()}`;
    if (title) title.textContent = scan.target || `Scan #${id}`;
    let pane = '';
    switch (m.tab) {
      case 'logs': pane = scanLogsPane(m); break;
      case 'findings': pane = scanFindingsPane(m); break;
      case 'assets': pane = scanAssetsPane(m); break;
      case 'nik': pane = scanNikPane(m); break;
      default: pane = scanOverviewPane(m); break;
    }
    body.innerHTML = `<div class="modal-tabs" role="tablist" aria-label="Bagian detail scan">${scanTabButtons(m)}</div><div class="modal-pane" role="tabpanel">${pane}</div>`;
  }

  async function loadScanModal() {
    const m = S.modal;
    if (!m) return;
    const id = m.id;
    const [detail, fRes, aRes, lRes] = await Promise.all([
      api(`/api/scans/${id}`),
      api(`/api/scans/${id}/findings?limit=1000`),
      api(`/api/scans/${id}/assets`),
      api(`/api/scans/${id}/logs`),
    ]);
    if (S.modal !== m) return;
    m.scan = detail.scan || {};
    m.findings = fRes.findings || [];
    m.assets = aRes.assets || [];
    m.logs = lRes.lines || [];
    m.loaded = { findings: true, assets: true, logs: true };
    m.dirty = { findings: false, assets: false, logs: false };
    m.dirtyFindings = false;
    m.dirtyAssets = false;
    m.pending = 0;
    if (!m.tab) m.tab = m.scan.has_nik_result ? 'nik' : 'overview';
    if (m.tab === 'nik' && !m.scan.has_nik_result) m.tab = 'overview';
    renderScanModal();
  }

  async function refreshScanModal(opts = {}) {
    const m = S.modal;
    if (!m) return;
    try {
      await loadScanModal();
    } catch (err) {
      if (!opts.silent) toast(err.message || 'Gagal memuat ulang detail scan.', 'error');
    }
  }

  async function openScan(id) {
    const dlg = $('#scan-dialog');
    if (!dlg) return;
    const numId = intOr(id, 0);
    if (!numId) return;
    S.modal = {
      id: numId, tab: null, scan: null, findings: [], assets: [], logs: [],
      loaded: { findings: false, assets: false, logs: false },
      dirty: { findings: false, assets: false, logs: false },
      dirtyFindings: false, dirtyAssets: false, pending: 0,
    };
    const kicker = $('#scan-dialog-kicker');
    const title = $('#scan-dialog-title');
    const body = $('#scan-dialog-body');
    if (kicker) kicker.textContent = `DETAIL SCAN #${numId}`;
    if (title) title.textContent = `Scan #${numId}`;
    if (body) body.innerHTML = '<p class="empty-note">Memuat detail scan…</p>';
    if (typeof dlg.showModal === 'function') {
      if (!dlg.open) dlg.showModal();
    } else {
      dlg.setAttribute('open', '');
    }
    try {
      await loadScanModal();
    } catch (err) {
      if (S.modal && Number(S.modal.id) === numId && body) {
        body.innerHTML = `<p class="empty-note">Gagal memuat scan: ${esc(err.message || 'kesalahan tidak dikenal')}</p>`;
      }
    }
  }

  function closeScanModal() {
    const dlg = $('#scan-dialog');
    S.modal = null;
    closeDialog(dlg, 'close');
  }

  async function fetchScanSub(m, kind) {
    const id = m.id;
    try {
      if (kind === 'logs') {
        const r = await api(`/api/scans/${id}/logs`);
        if (S.modal !== m) return;
        m.logs = r.lines || [];
        m.loaded.logs = true;
        m.dirty.logs = false;
      } else if (kind === 'findings') {
        const r = await api(`/api/scans/${id}/findings?limit=1000`);
        if (S.modal !== m) return;
        m.findings = r.findings || [];
        m.loaded.findings = true;
        m.dirty.findings = false;
        m.dirtyFindings = false;
      } else if (kind === 'assets') {
        const r = await api(`/api/scans/${id}/assets`);
        if (S.modal !== m) return;
        m.assets = r.assets || [];
        m.loaded.assets = true;
        m.dirty.assets = false;
        m.dirtyAssets = false;
      }
      if (S.modal === m && m.tab === kind) renderScanModal();
    } catch (err) {
      if (S.modal === m && m.tab === kind) {
        const body = $('#scan-dialog-body');
        if (body) body.innerHTML = `<div class="modal-tabs" role="tablist">${scanTabButtons(m)}</div><p class="empty-note">Gagal memuat bagian ini: ${esc(err.message || 'kesalahan tidak dikenal')}</p>`;
      }
    }
  }

  async function switchScanTab(tab) {
    const m = S.modal;
    if (!m || !m.scan) return;
    if (tab === 'nik' && !m.scan.has_nik_result) return;
    m.tab = tab;
    renderScanModal();
    if (tab === 'logs' && (m.dirty.logs || !m.loaded.logs)) await fetchScanSub(m, 'logs');
    else if (tab === 'findings' && (m.dirty.findings || m.dirtyFindings || !m.loaded.findings)) await fetchScanSub(m, 'findings');
    else if (tab === 'assets' && (m.dirty.assets || m.dirtyAssets || !m.loaded.assets)) await fetchScanSub(m, 'assets');
  }

  function appendModalLog(line) {
    const view = $('#scan-log-view');
    if (!view) return;
    const text = String(line === null || line === undefined ? '' : line);
    view.textContent += (view.textContent ? '\n' : '') + text;
    view.scrollTop = view.scrollHeight;
  }

  // ------------------------------------------------------------------------
  // Temuan
  // ------------------------------------------------------------------------
  function renderFindingsFilters() {
    const host = $('#findings-sev-filter');
    if (!host) return;
    const st = S.findings;
    const by = st.bySeverity || {};
    const totalAll = SEVS.reduce((n, s) => n + intOr(by[s], 0), 0);
    const chip = (sev, label, count) => `<button type="button" class="sev-chip ${st.severity === sev ? 'is-active' : ''}" data-act="findings-sev" data-sev="${sev}" style="--chip:${sev ? SEV_COLORS[sev] : '#e3a455'}" aria-pressed="${st.severity === sev ? 'true' : 'false'}"><span class="sev-chip__dot"></span><span>${esc(label)}</span><span class="sev-chip__count">${intOr(count, 0)}</span></button>`;
    host.innerHTML = chip('', 'semua', totalAll) + SEVS.map((s) => chip(s, s, by[s])).join('');
  }

  function renderFindingsList() {
    const host = $('#findings-list');
    if (!host) return;
    const st = S.findings;
    if (!st.items.length) {
      const filtered = Boolean(st.q || st.severity);
      host.innerHTML = `<p class="empty-note">${filtered ? 'Tidak ada temuan yang cocok dengan filter.' : 'Belum ada temuan. Jalankan scan atau pindai kode untuk mengisi registri.'}</p>`;
    } else {
      host.innerHTML = st.items.map(findingCard).join('');
    }
    renderPager($('#findings-pager'), st.total, st.limit, st.offset, 'findings');
  }

  async function loadFindings() {
    const st = S.findings;
    const qs = new URLSearchParams();
    qs.set('limit', String(st.limit));
    qs.set('offset', String(st.offset));
    if (st.severity) qs.set('severity', st.severity);
    if (st.q) qs.set('q', st.q);
    const data = await api(`/api/findings?${qs.toString()}`);
    st.items = data.findings || [];
    st.total = intOr(data.total, 0);
    st.bySeverity = data.by_severity || {};
    if (!st.items.length && st.offset > 0 && st.total > 0) {
      st.offset = Math.max(0, Math.floor((st.total - 1) / st.limit) * st.limit);
      return loadFindings();
    }
    renderFindingsFilters();
    renderFindingsList();
  }

  // ------------------------------------------------------------------------
  // Aset
  // ------------------------------------------------------------------------
  function renderAssetKinds(kinds) {
    const sel = $('#assets-kind');
    if (!sel) return;
    const cur = S.assets.kind;
    sel.innerHTML = '<option value="">Semua jenis</option>' + (kinds || []).map((k) => `<option value="${esc(k.kind)}">${esc(k.kind)} (${intOr(k.count, 0)})</option>`).join('');
    sel.value = cur;
  }

  function assetRowHtml(a) {
    const meta = a.meta || {};
    const sid = intOr(a.scan_id, 0);
    const summary = assetMetaSummary(meta);
    return `<tr>
      <td><span class="pill">${esc(a.kind || 'asset')}</span></td>
      <td class="cell-mono wrap-any">${esc(a.value || '—')}</td>
      <td class="cell-dim">${sid ? `<button type="button" class="linklike" data-act="open-scan" data-id="${sid}">#${sid}</button>` : '—'}</td>
      <td class="cell-dim wrap-any">${esc(summary)}</td>
      <td class="cell-dim nowrap">${esc(fmtWhen(a.created_at))}</td>
    </tr>`;
  }

  function renderAssetsList() {
    const host = $('#assets-list');
    if (!host) return;
    const st = S.assets;
    if (!st.items.length) {
      host.innerHTML = `<p class="empty-note">${st.q || st.kind ? 'Tidak ada aset yang cocok dengan filter.' : 'Belum ada aset terpetakan. Aset muncul setelah scan selesai.'}</p>`;
    } else {
      host.innerHTML = `<table class="data-table">
        <thead><tr><th>Jenis</th><th>Nilai</th><th>Scan</th><th>Metadata</th><th>Waktu</th></tr></thead>
        <tbody>${st.items.map(assetRowHtml).join('')}</tbody>
      </table>`;
    }
    renderPager($('#assets-pager'), st.total, st.limit, st.offset, 'assets');
  }

  async function loadAssets() {
    const st = S.assets;
    const qs = new URLSearchParams();
    qs.set('limit', String(st.limit));
    qs.set('offset', String(st.offset));
    if (st.kind) qs.set('kind', st.kind);
    if (st.q) qs.set('q', st.q);
    const data = await api(`/api/assets?${qs.toString()}`);
    st.items = data.assets || [];
    st.total = intOr(data.total, 0);
    if (!st.items.length && st.offset > 0 && st.total > 0) {
      st.offset = Math.max(0, Math.floor((st.total - 1) / st.limit) * st.limit);
      return loadAssets();
    }
    if (Array.isArray(data.kinds)) renderAssetKinds(data.kinds);
    renderAssetsList();
  }

  // ------------------------------------------------------------------------
  // NIK — analisis struktur offline (nama = label dari pengguna)
  // ------------------------------------------------------------------------
  function nikSummaryStatsHtml(batch) {
    const b = batch || {};
    const g = b.gender || {};
    const stats = [
      { label: 'Total entri', num: intOr(b.total, 0), tone: '' },
      { label: 'Valid', num: intOr(b.valid, 0), tone: 'nik-stat--ok' },
      { label: 'Tidak valid', num: intOr(b.invalid, 0), tone: 'nik-stat--bad' },
      { label: 'Duplikat', num: intOr(b.duplicates, 0), tone: 'nik-stat--brass' },
      { label: 'Laki-laki', num: intOr(g['Laki-laki'], 0), tone: 'nik-stat--aqua' },
      { label: 'Perempuan', num: intOr(g['Perempuan'], 0), tone: 'nik-stat--aqua' },
    ];
    return stats.map((s) => `<div class="nik-stat ${s.tone}"><span class="nik-stat__num">${s.num}</span><span class="nik-stat__label">${esc(s.label)}</span></div>`).join('');
  }

  function nikSummaryHtml(batch) {
    return `<div class="nik-summary">${nikSummaryStatsHtml(batch)}</div>`;
  }

  function nikProvinceRowsHtml(batch) {
    const bp = (batch && batch.by_province) || {};
    const entries = Object.entries(bp).filter(([, n]) => intOr(n, 0) > 0).sort((a, b) => intOr(b[1], 0) - intOr(a[1], 0));
    if (!entries.length) return '';
    const max = intOr(entries[0][1], 1) || 1;
    return entries.map(([name, n]) => {
      const count = intOr(n, 0);
      const pct = Math.max(2, Math.round((count / max) * 100));
      return `<div class="bar-row">
        <span class="bar-row__label" title="${esc(name)}">${esc(name)}</span>
        <div class="bar-row__track"><div class="bar-row__fill" style="width:${pct}%"></div></div>
        <span class="bar-row__val">${count}</span>
      </div>`;
    }).join('');
  }

  function nikProvinceHtml(batch) {
    const rows = nikProvinceRowsHtml(batch);
    return rows ? `<div class="bar-list">${rows}</div>` : '';
  }

  function nikResultsHtml(batch) {
    const rows = Array.isArray(batch && batch.results) ? batch.results : [];
    if (!rows.length) return '';
    const body = rows.map((r) => {
      const valid = r.valid !== false;
      const region = [
        r.province && r.province.name,
        r.regency && r.regency.name,
        r.district && r.district.name,
      ].filter(Boolean).join(' / ');
      const notes = [];
      (r.errors || []).forEach((e) => notes.push(`<span class="nik-err">${esc(e)}</span>`));
      (r.warnings || []).forEach((w) => notes.push(`<span class="nik-warn">${esc(w)}</span>`));
      const birth = r.birth_date
        ? `${esc(r.birth_date)}${r.age !== null && r.age !== undefined ? ` · ${esc(r.age)} th` : ''}`
        : '—';
      const nama = r.name
        ? `${esc(r.name)}${r.name_source === 'input' ? '<span class="cell-sub">label dari Anda</span>' : ''}`
        : '<span class="dim">—</span>';
      return `<tr class="${valid ? '' : 'is-invalid'}">
        <td class="nik-cell">${esc(r.nik || '—')}</td>
        <td class="nik-name">${nama}</td>
        <td>${valid ? '<span class="status-tag status-tag--on">valid</span>' : '<span class="status-tag status-tag--danger">tidak valid</span>'}</td>
        <td>${esc(r.gender || '—')}</td>
        <td class="cell-mono nowrap">${birth}</td>
        <td class="cell-dim wrap-any">${esc(region || '—')}${r.serial ? `<span class="cell-sub">serial ${esc(r.serial)}</span>` : ''}</td>
        <td>${notes.join(' ') || '<span class="dim">—</span>'}</td>
      </tr>`;
    }).join('');
    return `<div class="table-wrap"><table class="data-table nik-table">
      <thead><tr><th>NIK</th><th>Nama (label)</th><th>Status</th><th>Gender</th><th>Lahir / usia</th><th>Wilayah</th><th>Catatan</th></tr></thead>
      <tbody>${body}</tbody>
    </table></div>`;
  }

  function nikSingleCardHtml(r) {
    if (!r) return '';
    const valid = r.valid !== false;
    const cells = [
      ['Jenis kelamin', r.gender || '—'],
      ['Tanggal lahir', r.birth_date || '—'],
      ['Usia', r.age !== null && r.age !== undefined ? `${r.age} tahun` : '—'],
      ['Provinsi', r.province ? `${r.province.name} (${r.province.code})` : '—'],
      ['Kabupaten/Kota', r.regency ? `${r.regency.name} (${r.regency.code})` : '—'],
      ['Kecamatan', r.district ? `${r.district.name} (${r.district.code})` : '—'],
      ['Serial', r.serial || '—'],
      ['Aturan tahun lahir', r.birth_year_rule || '—'],
    ];
    const notes = [
      ...(r.errors || []).map((e) => `<span class="nik-err">${esc(e)}</span>`),
      ...(r.warnings || []).map((w) => `<span class="nik-warn">${esc(w)}</span>`),
    ].join(' ');
    return `<div class="single-card ${valid ? '' : 'single-card--invalid'}">
      <div class="single-card__head">
        <div>
          <div class="single-card__nik">${esc(r.nik || '—')}</div>
          <div class="single-card__name">${r.name ? `Label nama: ${esc(r.name)}` : 'Tanpa label nama — nama tidak dicari daring'}</div>
        </div>
        ${valid ? '<span class="status-tag status-tag--on">struktur valid</span>' : '<span class="status-tag status-tag--danger">tidak valid</span>'}
      </div>
      ${notes ? `<div>${notes}</div>` : ''}
      <div class="single-card__grid">${cells.map(([k, v]) => `<div><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`).join('')}</div>
    </div>`;
  }

  function renderNikBatch(batch) {
    S.nik.batch = batch || null;
    const sum = $('#nik-summary');
    const prov = $('#nik-province');
    const res = $('#nik-results');
    const csvBtn = $('#nik-export-csv');
    const jsonBtn = $('#nik-export-json');
    const has = Boolean(batch && Array.isArray(batch.results) && batch.results.length);
    if (csvBtn) csvBtn.disabled = !has;
    if (jsonBtn) jsonBtn.disabled = !has;
    if (!sum) return;
    if (!has) {
      sum.className = 'nik-summary empty-note';
      sum.textContent = 'Belum ada hasil. Tempel daftar NIK lalu klik Analisis sekarang.';
      if (prov) prov.innerHTML = '';
      if (res) res.innerHTML = '';
      return;
    }
    sum.className = 'nik-summary';
    sum.innerHTML = nikSummaryStatsHtml(batch);
    if (prov) prov.innerHTML = nikProvinceRowsHtml(batch);
    if (res) res.innerHTML = nikResultsHtml(batch);
  }

  function ensureNikInit() {
    if (ensureNikInit.done) return;
    ensureNikInit.done = true;
    const stats = (S.boot && S.boot.nik && S.boot.nik.regions) || {};
    const rs = $('#nik-region-stats');
    if (rs) rs.textContent = `${stats.provinces || 0} provinsi · ${stats.regencies || 0} kab/kota · ${stats.districts || 0} kecamatan`;
    renderNikBatch(S.nik.batch);
  }

  async function runNikBatch() {
    const btn = $('#nik-scan-btn');
    const text = (($('#nik-input') || {}).value) || '';
    if (!text.trim()) { toast('Tempel minimal satu NIK terlebih dahulu.', 'warn'); return; }
    const ref = (($('#nik-refdate') || {}).value) || '';
    await withBusy(btn, async () => {
      try {
        const body = { text };
        if (ref) body.reference_date = ref;
        const data = await api('/api/nik/scan', { method: 'POST', body });
        S.nik.lastText = text;
        S.nik.lastRef = ref;
        renderNikBatch(data.batch);
        const b = data.batch || {};
        const invalid = intOr(b.invalid, 0);
        toast(`Analisis selesai: ${intOr(b.valid, 0)} valid · ${invalid} tidak valid · ${intOr(b.duplicates, 0)} duplikat.`, invalid ? 'info' : 'ok', 5200);
      } catch (err) {
        toast(err.message || 'Gagal menganalisis NIK.', 'error', 6000);
      }
    });
  }

  async function runNikJob() {
    const btn = $('#nik-job-btn');
    const text = (($('#nik-input') || {}).value) || '';
    if (!text.trim()) { toast('Tempel minimal satu NIK untuk disimpan sebagai scan.', 'warn'); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/scans', { method: 'POST', body: { profile: 'nik-scan', text } });
        const id = intOr(data.id, 0);
        mergeLiveScan(Object.assign({}, data.scan || {}, { id, status: 'queued', profile: 'nik-scan' }));
        toast(`Scan NIK #${id} masuk antrean. Hasil tersimpan dapat dibuka dari daftar scan.`, 'ok', 5200);
        if (S.currentTab === 'scans') loadScans().catch(() => {});
      } catch (err) {
        toast(err.message || 'Gagal menyimpan scan NIK.', 'error', 6000);
      }
    });
  }

  function nikExample() {
    const ta = $('#nik-input');
    if (!ta) return;
    ta.value = [
      '3201011505900001,Budi Santoso',
      '3201015508900002,Siti Aminah',
      '3273010101850003,Andi Wijaya',
      '3578015007920004,Rina Kartika',
      '3171010101900005,',
      '3201015008950006,Dewi Lestari',
    ].join('\n');
    ta.focus();
    toast('Contoh 6 NIK valid diisi. Nama hanyalah label dari Anda, bukan hasil pencarian.', 'info', 4200);
  }

  function nikClear() {
    const ta = $('#nik-input');
    if (ta) ta.value = '';
    const file = $('#nik-file');
    if (file) file.value = '';
    S.nik.lastText = '';
    S.nik.lastRef = '';
    renderNikBatch(null);
  }

  function nikFileImport(input) {
    const file = input && input.files && input.files[0];
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      toast('Berkas terlalu besar (maks 2 MB).', 'warn');
      input.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const ta = $('#nik-input');
      if (ta) ta.value = String(reader.result || '');
      toast(`Berkas ${file.name} dimuat ke kotak entri. Klik Analisis sekarang untuk memproses.`, 'ok', 4000);
    };
    reader.onerror = () => toast('Gagal membaca berkas.', 'error');
    reader.readAsText(file);
  }

  async function nikSingle() {
    const nik = (($('#nik-single') || {}).value || '').trim();
    const name = (($('#nik-single-name') || {}).value || '').trim();
    const host = $('#nik-single-result');
    if (!nik) { toast('Masukkan NIK 16 digit.', 'warn'); return; }
    try {
      const body = { nik };
      if (name) body.name = name;
      const data = await api('/api/nik/parse', { method: 'POST', body });
      S.nik.single = data.result || null;
      if (host) host.innerHTML = nikSingleCardHtml(data.result);
    } catch (err) {
      if (host) host.innerHTML = `<p class="empty-note">${esc(err.message || 'Gagal memeriksa NIK.')}</p>`;
    }
  }

  async function nikRegionSearch() {
    const q = ((($('#nik-region-q') || {}).value) || '').trim();
    const host = $('#nik-regions');
    if (!host) return;
    if (!q) {
      host.innerHTML = '<p class="empty-note">Ketik nama wilayah atau kode untuk mencari.</p>';
      return;
    }
    try {
      const data = await api(`/api/nik/regions?q=${encodeURIComponent(q)}&limit=50`);
      const items = data.regions || [];
      if (!items.length) {
        host.innerHTML = '<p class="empty-note">Wilayah tidak ditemukan. Coba nama lain atau kode 2/4/6 digit.</p>';
        return;
      }
      host.innerHTML = items.map((r) => {
        const parent = [r.province, r.regency].filter(Boolean).join(' / ');
        return `<div class="region-item" title="${esc(parent)}">
          <code>${esc(r.code || '')}</code>
          <span class="region-item__name">${esc(r.name || '')}</span>
          <span class="region-item__lvl">${esc(r.level || '')}</span>
        </div>`;
      }).join('');
    } catch (err) {
      host.innerHTML = `<p class="empty-note">${esc(err.message || 'Gagal mencari wilayah.')}</p>`;
    }
  }

  async function nikExportCurrent(format) {
    const hasBatch = Boolean(S.nik.batch && Array.isArray(S.nik.batch.results) && S.nik.batch.results.length);
    if (!hasBatch || !S.nik.lastText) {
      toast('Jalankan analisis terlebih dahulu sebelum mengekspor.', 'warn');
      return;
    }
    const body = { format, text: S.nik.lastText };
    if (S.nik.lastRef) body.reference_date = S.nik.lastRef;
    try {
      const name = await apiDownload('/api/nik/export', body, format === 'csv' ? 'goodseye-nik.csv' : 'goodseye-nik.json');
      toast(`Berkas ${name} diunduh.`, 'ok');
    } catch (err) {
      toast(err.message || 'Gagal mengekspor NIK.', 'error');
    }
  }

  async function nikExportScan(scanId, format) {
    const id = intOr(scanId, 0);
    if (!id) return;
    try {
      const name = await apiDownload('/api/nik/export', { format, scan_id: id }, format === 'csv' ? 'goodseye-nik.csv' : 'goodseye-nik.json');
      toast(`Berkas ${name} diunduh.`, 'ok');
    } catch (err) {
      toast(err.message || 'Gagal mengekspor hasil NIK scan.', 'error');
    }
  }

  // ------------------------------------------------------------------------
  // Recon: scope allowlist, auth profile, dork
  // ------------------------------------------------------------------------
  const AP_TYPE_LABELS = {
    bearer: 'Bearer token', api_key: 'API key', header: 'Header statis', cookie: 'Cookie',
    basic: 'Basic auth', form: 'Form login', oauth2_client: 'OAuth2 client credentials',
  };
  const AP_FIELDS = {
    bearer: [
      { name: 'token', label: 'Token', type: 'password', required: true, placeholder: 'token akses…' },
      { name: 'header', label: 'Nama header', default: 'Authorization' },
      { name: 'prefix', label: 'Prefix header', default: 'Bearer ', hint: 'Sertakan spasi di belakang (mis. "Bearer "). Kosongkan untuk mengirim token apa adanya.' },
    ],
    api_key: [
      { name: 'value', label: 'API key', type: 'password', required: true, placeholder: 'nilai API key…' },
      { name: 'header', label: 'Nama header', default: 'X-API-Key' },
      { name: 'query_param', label: 'Query parameter', placeholder: 'opsional, mis. api_key', hint: 'Bila diisi, API key juga dikirim lewat query string.' },
    ],
    header: [
      { name: 'raw', label: 'Header (satu per baris: Nama: nilai)', type: 'textarea', required: true, wide: true, rows: 3, placeholder: 'X-API-Key: rahasia\nX-Custom: nilai' },
    ],
    cookie: [
      { name: 'raw', label: 'Cookie (format nama=nilai; dipisah titik koma)', type: 'textarea', required: true, wide: true, rows: 3, placeholder: 'session=abc123; token=xyz' },
    ],
    basic: [
      { name: 'username', label: 'Username', required: true, placeholder: 'user' },
      { name: 'password', label: 'Password', type: 'password', placeholder: 'password' },
    ],
    form: [
      { name: 'login_url', label: 'URL login', type: 'url', required: true, wide: true, placeholder: 'https://app.example.com/login' },
      { name: 'username', label: 'Username', required: true },
      { name: 'password', label: 'Password', type: 'password', required: true },
      { name: 'username_field', label: 'Field username', default: 'username' },
      { name: 'password_field', label: 'Field password', default: 'password' },
      { name: 'method', label: 'Method', type: 'select', options: ['POST', 'GET'], default: 'POST' },
      { name: 'content_type', label: 'Content-Type', type: 'select', options: ['form', 'json'], default: 'form' },
      { name: 'token_field', label: 'Field token di respons', placeholder: 'opsional, mis. access_token' },
      { name: 'token_header', label: 'Header token', default: 'Authorization' },
      { name: 'fail_text', label: 'Teks gagal login', placeholder: 'opsional, mis. invalid credentials', wide: true },
    ],
    oauth2_client: [
      { name: 'token_url', label: 'Token URL', type: 'url', required: true, wide: true, placeholder: 'https://auth.example.com/oauth/token' },
      { name: 'client_id', label: 'Client ID', required: true },
      { name: 'client_secret', label: 'Client secret', type: 'password', required: true },
      { name: 'scope', label: 'Scope', placeholder: 'opsional, mis. read:all' },
      { name: 'token_header', label: 'Header token', default: 'Authorization' },
      { name: 'client_auth', label: 'Autentikasi client', type: 'select', options: ['body', 'basic'], default: 'body' },
    ],
  };

  function apFieldHtml(spec, prefix) {
    const id = `${prefix}-${spec.name}`;
    const req = spec.required ? ' <span class="req-mark" aria-hidden="true">*</span>' : '';
    const style = spec.wide ? ' style="grid-column:1 / -1"' : '';
    let input = '';
    if (spec.type === 'textarea') {
      input = `<textarea id="${esc(id)}" data-ap-field="${esc(spec.name)}" rows="${intOr(spec.rows, 3)}" spellcheck="false" placeholder="${esc(spec.placeholder || '')}" ${spec.required ? 'required' : ''}>${esc(spec.default || '')}</textarea>`;
    } else if (spec.type === 'select') {
      const opts = (spec.options || []).map((o) => `<option value="${esc(o)}" ${o === spec.default ? 'selected' : ''}>${esc(o)}</option>`).join('');
      input = `<select id="${esc(id)}" data-ap-field="${esc(spec.name)}">${opts}</select>`;
    } else {
      input = `<input id="${esc(id)}" type="${esc(spec.type || 'text')}" data-ap-field="${esc(spec.name)}" value="${esc(spec.default || '')}" placeholder="${esc(spec.placeholder || '')}" autocomplete="off" spellcheck="false" ${spec.required ? 'required' : ''}>`;
    }
    return `<div class="field"${style}><label for="${esc(id)}">${esc(spec.label)}${req}</label>${input}${spec.hint ? `<p class="field-hint">${esc(spec.hint)}</p>` : ''}</div>`;
  }

  function renderApFields(type) {
    const host = $('#ap-fields');
    if (!host) return;
    const key = AP_FIELDS[type] ? type : 'bearer';
    const specs = AP_FIELDS[key] || [];
    host.innerHTML = specs.length ? `<div class="field-row">${specs.map((s) => apFieldHtml(s, 'ap')).join('')}</div>` : '';
  }

  function collectApFields(type) {
    const cfg = {};
    const specs = AP_FIELDS[type] || [];
    for (const spec of specs) {
      const el = $(`#ap-fields [data-ap-field="${spec.name}"]`);
      let raw = el ? el.value : '';
      if (spec.name === 'prefix') { cfg.prefix = raw; continue; }
      if (spec.type === 'password') {
        if (!raw) {
          if (spec.required) throw new Error(`Field "${spec.label}" wajib diisi.`);
          continue;
        }
        cfg[spec.name] = raw;
        continue;
      }
      raw = raw.trim();
      if (!raw) {
        if (spec.required) throw new Error(`Field "${spec.label}" wajib diisi.`);
        continue;
      }
      cfg[spec.name] = raw;
    }
    return cfg;
  }

  function apMetaText(p) {
    const bits = [AP_TYPE_LABELS[p.type] || p.type || '—'];
    const headers = p.headers || {};
    const hKeys = Object.keys(headers);
    if (p.type === 'cookie') {
      const cKeys = Object.keys(p.cookies || {});
      if (cKeys.length) bits.push(`cookie: ${cKeys.join(', ')}`);
    } else if (hKeys.length) {
      bits.push(hKeys.map((k) => `${k}: ${headers[k]}`).join(' · '));
    }
    const flow = p.flow || {};
    if (flow.login_url) bits.push(`login ${flow.login_url}`);
    if (flow.token_url) bits.push(`token ${flow.token_url}`);
    if (Array.isArray(p.token_fields) && p.token_fields.length) bits.push(`field: ${p.token_fields.join(', ')}`);
    if (p.updated_at) bits.push(`diperbarui ${fmtWhen(p.updated_at)}`);
    return bits.join(' · ');
  }

  function renderAuthProfilesList() {
    const host = $('#authprofiles-list');
    if (!host) return;
    const items = S.authProfiles || [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Belum ada auth profile tersimpan. Tambahkan lewat formulir di bawah.</p>';
      return;
    }
    host.innerHTML = items.map((p) => `<div class="profile-card">
      <div class="profile-card__body">
        <span class="profile-card__name">${esc(p.name || '—')}</span>
        <span class="profile-card__meta">${esc(apMetaText(p))}</span>
      </div>
      <div class="profile-card__side">
        <span class="pill pill--profile">${esc(p.type || '—')}</span>
        <button type="button" class="btn btn--danger-ghost btn--xs" data-act="ap-del" data-name="${esc(p.name || '')}">Hapus</button>
      </div>
    </div>`).join('');
  }

  function fillScanAuthOptions() {
    const sel = $('#scan-auth');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '<option value="">— tanpa auth —</option>' + (S.authProfiles || []).map((p) => (
      `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.type)})</option>`
    )).join('');
    if (prev && (S.authProfiles || []).some((p) => p.name === prev)) sel.value = prev;
  }

  async function loadAuthProfiles(forceFields = false) {
    const data = await api('/api/auth-profiles');
    S.authProfiles = Array.isArray(data.profiles) ? data.profiles : [];
    const types = (Array.isArray(data.types) && data.types.length) ? data.types : Object.keys(AP_TYPE_LABELS);
    const typeSel = $('#ap-type');
    if (typeSel) {
      const prev = typeSel.value;
      typeSel.innerHTML = types.map((t) => `<option value="${esc(t)}">${esc(AP_TYPE_LABELS[t] || t)} — ${esc(t)}</option>`).join('');
      if (prev && types.includes(prev)) typeSel.value = prev;
      const host = $('#ap-fields');
      if (forceFields || !host || !host.children.length) renderApFields(typeSel.value || types[0]);
    }
    fillScanAuthOptions();
    renderAuthProfilesList();
  }

  async function onAuthProfileSubmit(ev) {
    ev.preventDefault();
    const nameEl = $('#ap-name');
    const typeEl = $('#ap-type');
    const btn = $('#authprofile-form button[type="submit"]');
    const name = (nameEl ? nameEl.value : '').trim();
    const type = typeEl ? typeEl.value : 'bearer';
    if (!name) { toast('Nama profil wajib diisi.', 'warn'); if (nameEl) nameEl.focus(); return; }
    let config;
    try {
      config = collectApFields(type);
    } catch (err) {
      toast(err.message || 'Lengkapi field auth profile.', 'warn');
      return;
    }
    await withBusy(btn, async () => {
      try {
        await api('/api/auth-profiles', { method: 'POST', body: { name, type, config } });
        toast(`Auth profile "${name}" disimpan (terenkripsi).`, 'ok');
        if (nameEl) nameEl.value = '';
        if (typeEl) typeEl.value = type;
        await loadAuthProfiles(true);
        renderApFields(type);
      } catch (err) {
        toast(err.message || 'Gagal menyimpan auth profile.', 'error', 6000);
      }
    }, 'Menyimpan…');
  }

  async function deleteAuthProfile(name) {
    const ok = await openConfirm({
      title: 'Hapus auth profile',
      message: `Hapus auth profile "${name}"? Kredensial terenkripsi milik profil ini akan dibuang.`,
      okLabel: 'Hapus profil',
    });
    if (!ok) return;
    try {
      await api(`/api/auth-profiles/${encodeURIComponent(name)}`, { method: 'DELETE' });
      toast(`Auth profile "${name}" dihapus.`, 'ok');
      await loadAuthProfiles(false);
    } catch (err) {
      toast(err.message || 'Gagal menghapus auth profile.', 'error');
    }
  }

  function applyEngagementLists(list) {
    const items = (Array.isArray(list) ? list : []).filter((it) => it && String(it.engagement || '').trim());
    S.engagements = items.map((it) => ({ engagement: String(it.engagement).trim(), count: intOr(it.count, 0) }));
    const options = S.engagements.map((it) => `<option value="${esc(it.engagement)}">${esc(it.engagement)} (${it.count})</option>`).join('');
    ['engagement-list', 'engagement-list-recon', 'engagement-list-diff'].forEach((id) => {
      const dl = document.getElementById(id);
      if (dl) dl.innerHTML = S.engagements.map((it) => `<option value="${esc(it.engagement)}"></option>`).join('');
    });
    const filter = $('#scope-filter');
    if (filter) {
      const prev = S.scopesFilter || filter.value || '';
      filter.innerHTML = '<option value="">Semua engagement</option>' + options;
      filter.value = S.engagements.some((it) => it.engagement === prev) ? prev : '';
      S.scopesFilter = filter.value;
    }
  }

  function renderScopeList() {
    const host = $('#scope-list');
    if (!host) return;
    const rows = S.scopes || [];
    if (!rows.length) {
      host.innerHTML = `<p class="empty-note">${S.scopesFilter ? `Tidak ada scope untuk engagement "${esc(S.scopesFilter)}".` : 'Belum ada scope. Target di luar allowlist akan ditolak (deny by default).'}</p>`;
      return;
    }
    const body = rows.map((s) => `<tr>
      <td class="cell-strong">${esc(s.engagement || '—')}</td>
      <td class="cell-mono">${esc(s.target || '—')}</td>
      <td><span class="pill pill--profile">${esc(s.type || '—')}</span></td>
      <td class="cell-dim nowrap">${esc(s.created_at ? fmtWhen(s.created_at) : '—')}</td>
      <td class="cell-actions"><button type="button" class="btn btn--danger-ghost btn--xs" data-act="scope-del" data-id="${intOr(s.id, 0)}">Hapus</button></td>
    </tr>`).join('');
    host.innerHTML = `<table class="data-table">
      <thead><tr><th>Engagement</th><th>Target</th><th>Tipe</th><th>Ditambahkan</th><th></th></tr></thead>
      <tbody>${body}</tbody>
    </table>`;
  }

  async function loadScopes() {
    const filter = $('#scope-filter');
    if (filter) S.scopesFilter = filter.value || '';
    const q = S.scopesFilter ? `?engagement=${encodeURIComponent(S.scopesFilter)}` : '';
    const data = await api(`/api/scopes${q}`);
    S.scopes = Array.isArray(data.scopes) ? data.scopes : [];
    applyEngagementLists(data.engagements || []);
    renderScopeList();
  }

  async function onScopeSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const engEl = $('#scope-engagement');
    const targetEl = $('#scope-target');
    const typeEl = $('#scope-type');
    const engagement = (engEl ? engEl.value : '').trim();
    const target = (targetEl ? targetEl.value : '').trim();
    const type = typeEl ? typeEl.value : '';
    if (!engagement) { toast('Engagement wajib diisi.', 'warn'); if (engEl) engEl.focus(); return; }
    if (!target) { toast('Target scope wajib diisi.', 'warn'); if (targetEl) targetEl.focus(); return; }
    await withBusy(btn, async () => {
      try {
        const body = { engagement, target };
        if (type) body.type = type;
        const data = await api('/api/scopes', { method: 'POST', body });
        const row = data.scope || {};
        toast(`Scope ${row.type || type || ''} "${row.target || target}" ditambahkan ke ${engagement}.`, 'ok');
        if (targetEl) targetEl.value = '';
        await loadScopes();
      } catch (err) {
        toast(err.message || 'Gagal menambah scope.', 'error', 6000);
      }
    }, 'Menambah…');
  }

  async function deleteScope(id) {
    const row = (S.scopes || []).find((s) => Number(s.id) === Number(id));
    const ok = await openConfirm({
      title: 'Hapus scope',
      message: row ? `Hapus scope "${row.target}" (${row.type}) dari engagement "${row.engagement}"?` : 'Hapus scope ini dari allowlist?',
      okLabel: 'Hapus scope',
    });
    if (!ok) return;
    try {
      await api(`/api/scopes/${Number(id)}`, { method: 'DELETE' });
      toast('Scope dihapus.', 'ok');
      await loadScopes();
    } catch (err) {
      toast(err.message || 'Gagal menghapus scope.', 'error');
    }
  }

  function renderDorkResults(hostId, queries) {
    const host = typeof hostId === 'string' ? document.querySelector(hostId) : hostId;
    if (!host) return;
    const items = Array.isArray(queries) ? queries : [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Belum ada query dork. Isi target lalu klik Susun dork.</p>';
      return;
    }
    host.innerHTML = items.map((q) => {
      const query = String(q.query || '');
      const links = [
        q.url ? `<a href="${esc(q.url)}" target="_blank" rel="noopener noreferrer">Google</a>` : '',
        q.duckduckgo ? `<a href="${esc(q.duckduckgo)}" target="_blank" rel="noopener noreferrer">DuckDuckGo</a>` : '',
        q.bing ? `<a href="${esc(q.bing)}" target="_blank" rel="noopener noreferrer">Bing</a>` : '',
        `<button type="button" class="btn btn--ghost btn--xs" data-act="copy" data-copy="${esc(query)}">Salin</button>`,
      ].join('');
      return `<div class="dork-item">
        <code class="dork-item__q">${esc(query)}</code>
        <span class="dork-item__links">${links}</span>
      </div>`;
    }).join('');
  }

  async function runDork(targetId, typeId, resultHost, btn) {
    const targetEl = document.getElementById(targetId);
    const typeEl = document.getElementById(typeId);
    const target = (targetEl ? targetEl.value : '').trim();
    const targetType = typeEl ? typeEl.value : 'domain';
    if (!target) { toast('Target dork wajib diisi.', 'warn'); if (targetEl) targetEl.focus(); return; }
    const key = resultHost === '#util-dork-results' ? 'util' : 'recon';
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/utils/dork', { method: 'POST', body: { target, target_type: targetType } });
        const queries = Array.isArray(data.queries) ? data.queries : [];
        S.dork[key] = queries;
        renderDorkResults(resultHost, queries);
        if (!queries.length) toast('Tidak ada query dork yang dihasilkan untuk target ini.', 'warn');
      } catch (err) {
        toast(err.message || 'Gagal menyusun dork.', 'error', 6000);
      }
    }, 'Menyusun…');
  }

  // ------------------------------------------------------------------------
  // Kode: SAST + secret + SCA
  // ------------------------------------------------------------------------
  function codeScanLabel(scan) {
    return `#${intOr(scan && scan.id, 0)} · ${(scan && scan.target) || '—'}`;
  }

  function renderCodeHistory() {
    const host = $('#code-history');
    if (!host) return;
    const items = S.code.history || [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Belum ada riwayat pindaian kode. Pindai path atau URL repositori.</p>';
      return;
    }
    const currentId = S.code.current && S.code.current.scan ? intOr(S.code.current.scan.id, 0) : 0;
    host.innerHTML = items.map((s) => {
      const id = intOr(s.id, 0);
      const active = id && id === currentId;
      return `<button type="button" class="live-item live-item--btn" data-act="code-open" data-id="${id}" title="Buka hasil pindaian #${id}">
        <span class="live-item__dot live-item__dot--done"></span>
        <span class="live-item__body">
          <span class="live-item__title">${esc(s.target || '—')}</span>
          <span class="live-item__sub">${esc(s.language || 'auto')} · ${intOr(s.findings_count, 0)} temuan · ${esc(fmtWhen(s.created_at))}</span>
        </span>
        <span class="live-item__meta">${active ? 'DIBUKA' : `#${id}`}</span>
      </button>`;
    }).join('');
  }

  async function loadCodeHistory() {
    const data = await api('/api/code/scans?limit=30');
    S.code.history = Array.isArray(data.scans) ? data.scans : [];
    renderCodeHistory();
  }

  function codeRawTable(headers, rows) {
    return `<div class="table-wrap"><table class="data-table">
      <thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join('')}</tr></thead>
      <tbody>${rows.join('')}</tbody>
    </table></div>`;
  }

  function renderCodeRaw(report) {
    const matches = Array.isArray(report.matches) ? report.matches : [];
    const secrets = Array.isArray(report.secret_matches) ? report.secret_matches : [];
    const errors = Array.isArray(report.errors) ? report.errors : [];
    let html = '';
    if (matches.length) {
      const rows = matches.map((m) => `<tr>
        <td><span class="cell-strong">${esc(m.title || m.rule_id || '—')}</span><span class="cell-sub">${esc(m.rule_id || '')}</span></td>
        <td class="cell-mono">${esc(m.file || '—')}${m.line ? `:${esc(m.line)}` : ''}${m.column ? `:${esc(m.column)}` : ''}</td>
        <td>${sevBadge(m.severity)}</td>
        <td class="cell-dim wrap-any">${esc(String(m.snippet || '').slice(0, 240) || '—')}</td>
      </tr>`).join('');
      html += `<div class="raw-block"><h3>Match SAST (${matches.length})</h3>${codeRawTable(['Aturan', 'Lokasi', 'Severity', 'Cuplikan'], rows)}</div>`;
    } else {
      html += '<div class="raw-block"><h3>Match SAST (0)</h3><p class="empty-note empty-note--left">Tidak ada match SAST.</p></div>';
    }
    if (secrets.length) {
      const rows = secrets.map((s) => `<tr>
        <td><span class="cell-strong">${esc(s.secret_type || 'secret')}</span><span class="cell-sub">${esc(s.masked || '')}</span></td>
        <td class="cell-mono">${esc(s.location || s.file || '—')}${s.line ? `:${esc(s.line)}` : ''}</td>
        <td class="cell-dim">${esc(s.source || '—')}</td>
        <td class="cell-dim">${esc(s.confidence || '—')}</td>
        <td>${sevBadge(s.severity)}</td>
      </tr>`).join('');
      html += `<div class="raw-block"><h3>Secret (${secrets.length})</h3>${codeRawTable(['Tipe', 'Lokasi', 'Sumber', 'Confidence', 'Severity'], rows)}</div>`;
    } else {
      html += '<div class="raw-block"><h3>Secret (0)</h3><p class="empty-note empty-note--left">Tidak ada secret terdeteksi.</p></div>';
    }
    const sca = report.sca || null;
    if (sca) {
      let text = safeJson(sca);
      if (text.length > 40000) text = `${text.slice(0, 40000)}\n… (dipotong)`;
      html += `<div class="raw-block"><h3>SCA / OSV</h3><pre class="pre-raw">${esc(text)}</pre></div>`;
    } else {
      html += '<div class="raw-block"><h3>SCA / OSV</h3><p class="empty-note empty-note--left">SCA tidak dijalankan.</p></div>';
    }
    if (errors.length) {
      html += `<div class="raw-block"><h3>Error (${errors.length})</h3><ul>${errors.map((e) => `<li>${esc(String(e))}</li>`).join('')}</ul></div>`;
    }
    return html;
  }

  function renderCodeResult() {
    const panel = $('#code-result-panel');
    if (!panel) return;
    const cur = S.code.current;
    if (!cur || !cur.report) { panel.hidden = true; return; }
    const report = cur.report || {};
    const scan = cur.scan || {};
    const findings = Array.isArray(report.findings) ? report.findings : [];
    const secrets = Array.isArray(report.secret_matches) ? report.secret_matches : [];
    const sca = report.sca || null;
    const langs = report.languages || {};
    const langNames = Object.keys(langs);
    let vulnCount = 0;
    if (sca && Array.isArray(sca.results)) {
      sca.results.forEach((r) => { vulnCount += Array.isArray(r && r.vulnerabilities) ? r.vulnerabilities.length : 0; });
    }
    const pkgCount = sca ? intOr(sca.package_count, Array.isArray(sca.packages) ? sca.packages.length : 0) : 0;
    const topSev = SEVS.find((sev) => findings.some((f) => normSev(f.severity) === sev)) || 'info';
    const meta = report.secret_meta || {};
    panel.hidden = false;
    const title = $('#code-result-title');
    if (title) title.textContent = report.target || scan.target || '—';
    const metaEl = $('#code-result-meta');
    if (metaEl) {
      const parts = [`${intOr(report.files_scanned, 0)} file`];
      if (langNames.length) parts.push(langNames.slice(0, 4).join(', '));
      if (scan.created_at) parts.push(fmtFull(scan.created_at));
      if (report.truncated) parts.push('terpotong');
      metaEl.textContent = parts.join(' · ');
    }
    const summary = $('#code-result-summary');
    if (summary) {
      const cards = [
        { label: 'File dipindai', value: intOr(report.files_scanned, 0), sub: langNames.length ? langNames.slice(0, 3).join(', ') : 'bahasa otomatis', tone: 'aqua' },
        { label: 'Temuan', value: findings.length, sub: findings.length ? `severity tertinggi: ${topSev}` : 'tidak ada temuan', tone: findings.length ? topSev : 'info' },
        { label: 'Secret', value: secrets.length, sub: `${intOr(meta.files_scanned, 0)} file · ${intOr(meta.commits_scanned, 0)} commit`, tone: secrets.length ? 'critical' : 'brass' },
        { label: 'Paket SCA', value: pkgCount, sub: sca ? `${vulnCount} rentan · ${Array.isArray(sca.manifests) ? sca.manifests.length : 0} manifest` : 'SCA tidak dijalankan', tone: vulnCount ? 'critical' : 'info' },
      ];
      summary.innerHTML = cards.map((c) => `<div class="metric metric--${c.tone}">
        <span class="metric__label">${esc(c.label)}</span>
        <span class="metric__value">${esc(c.value)}</span>
        <span class="metric__sub">${esc(c.sub)}</span>
      </div>`).join('');
    }
    const findingsHost = $('#code-result-findings');
    if (findingsHost) {
      findingsHost.innerHTML = findings.length
        ? findings.map((f) => findingCard(f)).join('')
        : '<p class="empty-note">Tidak ada temuan pada pindaian ini.</p>';
    }
    const rawHost = $('#code-result-raw');
    if (rawHost) rawHost.innerHTML = renderCodeRaw(report);
    const details = $('#code-result-details');
    if (details) details.open = false;
    renderCodeHistory();
  }

  async function loadCodeRecord(id) {
    const rid = intOr(id, 0);
    if (!rid) return;
    try {
      const data = await api(`/api/code/scans/${rid}`);
      S.code.current = { scan: data.scan || {}, report: data.report || null };
      renderCodeResult();
      const panel = $('#code-result-panel');
      if (panel && !panel.hidden && typeof panel.scrollIntoView === 'function') {
        panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }
    } catch (err) {
      toast(err.message || 'Gagal membuka hasil pindaian kode.', 'error');
    }
  }

  async function onCodeSubmit(ev) {
    ev.preventDefault();
    const btn = $('#code-submit');
    const hint = $('#code-hint');
    const targetEl = $('#code-target');
    const target = (targetEl ? targetEl.value : '').trim();
    if (!target) { toast('Path lokal atau URL repositori wajib diisi.', 'warn'); if (targetEl) targetEl.focus(); return; }
    const languages = ((($('#code-languages') || {}).value) || '').trim();
    const maxFilesRaw = numOrNull((($('#code-maxfiles') || {}).value));
    const payload = {
      target,
      include_secrets: Boolean(($('#code-secrets') || {}).checked),
      include_sca: Boolean(($('#code-sca') || {}).checked),
      osv_query: Boolean(($('#code-osv') || {}).checked),
      include_history: Boolean(($('#code-git-history') || {}).checked),
      max_files: maxFilesRaw !== null ? Math.max(1, Math.min(5000, Math.round(maxFilesRaw))) : 2000,
    };
    if (languages) payload.languages = languages;
    const oldHint = hint ? hint.textContent : '';
    await withBusy(btn, async () => {
      if (hint) hint.textContent = 'Sedang memindai kode sumber. Proses dapat memakan waktu beberapa saat…';
      try {
        const data = await api('/api/code/scan', { method: 'POST', body: payload });
        const report = data.report || {};
        S.code.current = {
          scan: {
            id: intOr(data.record_id || data.id, 0),
            target: report.target || target,
            language: languages || 'auto',
            created_at: new Date().toISOString(),
          },
          report,
        };
        renderCodeResult();
        const findings = Array.isArray(report.findings) ? report.findings : [];
        toast(`Pindaian kode selesai: ${findings.length} temuan · ${intOr(report.files_scanned, 0)} file.`, findings.length ? 'info' : 'ok', 5200);
        try { await loadCodeHistory(); } catch (_e) { /* riwayat akan disegarkan nanti */ }
        const panel = $('#code-result-panel');
        if (panel && typeof panel.scrollIntoView === 'function') panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
      } catch (err) {
        toast(err.message || 'Pindaian kode gagal.', 'error', 7000);
      } finally {
        if (hint) hint.textContent = oldHint || 'Proses bisa memakan waktu beberapa detik hingga menit.';
      }
    }, 'Memindai…');
  }

  // ------------------------------------------------------------------------
  // Diff
  // ------------------------------------------------------------------------
  function diffChangeClass(changeType) {
    const t = String(changeType || '');
    if (t.startsWith('new_')) return 'added';
    if (t.startsWith('removed_')) return 'removed';
    return 'changed';
  }

  function diffTagFor(changeType) {
    const t = String(changeType || '');
    if (t.startsWith('new_')) return 'baru';
    if (t.startsWith('removed_')) return 'hilang';
    return 'berubah';
  }

  function diffStoredMessage(row) {
    const ctype = String((row && row.change_type) || '');
    const key = (row && row.asset_key) || '—';
    if (ctype.startsWith('new_')) return `Aset baru (${ctype.slice(4)}): ${key}`;
    if (ctype.startsWith('removed_')) return `Aset hilang (${ctype.slice(8)}): ${key}`;
    return `${ctype || 'perubahan'}: ${key}`;
  }

  function diffChangeHtml(change, opts = {}) {
    const cls = diffChangeClass(change.change_type);
    const title = opts.title || change.message || change.asset_key || change.change_type || 'Perubahan';
    const metaBits = [];
    if (change.asset_key && opts.title) metaBits.push(change.asset_key);
    if (change.change_type) metaBits.push(change.change_type);
    if (opts.extra) metaBits.push(opts.extra);
    return `<div class="change-item change-item--${cls}">
      <span class="change-item__sev">${sevBadge(change.severity)}</span>
      <span class="change-item__body">
        <span class="change-item__title">${esc(title)}</span>
        <span class="change-item__meta">${esc(metaBits.join(' · ') || '—')}</span>
      </span>
      <span class="change-item__tag">${esc(diffTagFor(change.change_type))}</span>${opts.side || ''}
    </div>`;
  }

  function renderStoredDiffs() {
    const host = $('#diff-stored');
    const count = $('#diff-stored-count');
    if (!host) return;
    const rows = (S.diff.data && Array.isArray(S.diff.data.diffs)) ? S.diff.data.diffs : [];
    if (count) count.textContent = String(rows.length);
    if (!rows.length) {
      host.innerHTML = '<p class="empty-note">Belum ada diff tersimpan. Bandingkan dua snapshot untuk mencatat perubahan aset.</p>';
      return;
    }
    host.innerHTML = rows.map((row) => {
      const extra = `#${intOr(row.from_scan, 0)} → #${intOr(row.to_scan, 0)} · ${row.engagement || 'tanpa engagement'} · ${fmtWhen(row.created_at)}`;
      const base = diffChangeHtml(
        { change_type: row.change_type, asset_key: row.asset_key, severity: row.severity },
        { title: diffStoredMessage(row), extra },
      );
      const loadBtn = `<button type="button" class="btn btn--ghost btn--xs" data-act="diff-load" data-from="${intOr(row.from_scan, 0)}" data-to="${intOr(row.to_scan, 0)}" title="Muat pasangan scan ini ke formulir">Muat</button>`;
      return base.replace(/<\/div>$/, `${loadBtn}</div>`);
    }).join('');
  }

  function updateDiffSelects(scans, pair) {
    const fromSel = $('#diff-from');
    const toSel = $('#diff-to');
    const hint = $('#diff-latest-hint');
    if (!fromSel || !toSel) return;
    const prevFrom = fromSel.value;
    const prevTo = toSel.value;
    const prevPair = S.diff.lastPair || null;
    const options = scans.map((s) => {
      const label = `#${intOr(s.scan_id, 0)} · ${s.engagement || 'tanpa engagement'} · ${intOr(s.assets, 0)} aset · ${fmtWhen(s.created_at)}`;
      return { id: String(intOr(s.scan_id, 0)), label };
    });
    const ids = new Set(options.map((o) => o.id));
    const html = (selected) => options.map((o) => `<option value="${esc(o.id)}" ${o.id === String(selected) ? 'selected' : ''}>${esc(o.label)}</option>`).join('');
    const nextFrom = ids.has(prevFrom) ? prevFrom : (pair ? String(pair[0]) : (options[0] ? options[0].id : ''));
    const nextTo = ids.has(prevTo) ? prevTo : (pair ? String(pair[1]) : (options[1] ? options[1].id : ''));
    // Bila pilihan lama sama dengan pasangan terbaru sebelumnya, ikuti pasangan baru.
    let applyPair = false;
    if (pair) {
      const sameAsOldPair = prevPair && prevPair.length === 2 && String(prevPair[0]) === prevFrom && String(prevPair[1]) === prevTo;
      if (!prevFrom || !prevTo || sameAsOldPair || !ids.has(prevFrom) || !ids.has(prevTo)) applyPair = true;
    }
    let selFrom = applyPair && pair ? String(pair[0]) : nextFrom;
    let selTo = applyPair && pair ? String(pair[1]) : nextTo;
    if (!options.length) { fromSel.innerHTML = ''; toSel.innerHTML = ''; }
    else {
      fromSel.innerHTML = html(selFrom);
      toSel.innerHTML = html(selTo);
      if (ids.has(selFrom)) fromSel.value = selFrom;
      if (ids.has(selTo)) toSel.value = selTo;
    }
    if (hint) {
      if (pair && pair.length === 2) {
        const pFrom = scans.find((s) => intOr(s.scan_id, 0) === intOr(pair[0], 0));
        hint.textContent = `Pasangan terbaru: #${intOr(pair[0], 0)} → #${intOr(pair[1], 0)}${pFrom && pFrom.engagement ? ` · ${pFrom.engagement}` : ''}`;
      } else {
        hint.textContent = 'Belum ada dua snapshot aset';
      }
    }
    S.diff.lastPair = pair && pair.length === 2 ? pair.map((v) => String(v)) : null;
  }

  async function loadDiffData() {
    const data = await api('/api/diffs');
    S.diff.data = data;
    const scans = Array.isArray(data.snapshot_scans) ? data.snapshot_scans : [];
    updateDiffSelects(scans, Array.isArray(data.latest_pair) ? data.latest_pair : null);
    renderStoredDiffs();
  }

  async function refreshStoredDiffs() {
    try {
      const data = await api('/api/diffs');
      S.diff.data = data;
      renderStoredDiffs();
    } catch (_e) { /* daftar tersimpan akan menyusul */ }
  }

  function renderDiffResult(diff) {
    const host = $('#diff-result');
    if (!host) return;
    if (!diff || typeof diff !== 'object') {
      host.className = 'diff-result empty-note';
      host.textContent = 'Tidak ada hasil diff.';
      return;
    }
    host.className = 'diff-result';
    const changes = Array.isArray(diff.changes) ? diff.changes : [];
    const summary = diff.summary || {};
    const sevCounts = {};
    changes.forEach((ch) => { const s = normSev(ch.severity); sevCounts[s] = (sevCounts[s] || 0) + 1; });
    const pills = [];
    pills.push(`<span class="pill pill--profile">#${intOr(diff.from_scan, 0)} → #${intOr(diff.to_scan, 0)}</span>`);
    pills.push(`<span class="pill">engagement ${esc(diff.engagement || '—')}</span>`);
    pills.push(`<span class="pill">aset lama ${intOr(diff.total_old, 0)}</span>`);
    pills.push(`<span class="pill">aset baru ${intOr(diff.total_new, 0)}</span>`);
    pills.push(`<span class="pill">${changes.length} perubahan</span>`);
    SEVS.forEach((sev) => {
      const n = changes.length ? intOr(sevCounts[sev], 0) : intOr(summary[sev], 0);
      if (n > 0) pills.push(`${sevBadge(sev)}<span class="pill">${n}</span>`);
    });
    let html = `<div class="diff-head">${pills.join('')}</div>`;
    if (!changes.length) {
      host.innerHTML = `${html}<p class="empty-note">Tidak ada perubahan aset antara kedua snapshot.</p>`;
      return;
    }
    const groups = [
      { key: 'added', title: 'Aset baru', items: changes.filter((c) => diffChangeClass(c.change_type) === 'added') },
      { key: 'removed', title: 'Aset hilang', items: changes.filter((c) => diffChangeClass(c.change_type) === 'removed') },
      { key: 'changed', title: 'Berubah', items: changes.filter((c) => diffChangeClass(c.change_type) === 'changed') },
    ];
    groups.forEach((g) => {
      if (!g.items.length) return;
      html += `<div class="diff-group">
        <div class="diff-group__title">${esc(g.title)} <span class="count-badge">${g.items.length}</span></div>
        ${g.items.map((ch) => diffChangeHtml(ch)).join('')}
      </div>`;
    });
    host.innerHTML = html;
  }

  async function onDiffSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const fromScan = intOr((($('#diff-from') || {}).value), 0);
    const toScan = intOr((($('#diff-to') || {}).value), 0);
    const engagement = ((($('#diff-engagement') || {}).value) || '').trim();
    if (!fromScan || !toScan) { toast('Pilih scan asal dan scan tujuan terlebih dahulu.', 'warn'); return; }
    if (fromScan === toScan) { toast('Scan asal dan tujuan harus berbeda.', 'warn'); return; }
    const body = { from_scan: fromScan, to_scan: toScan };
    if (engagement) body.engagement = engagement;
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/diff', { method: 'POST', body });
        S.diff.result = data.diff || null;
        renderDiffResult(S.diff.result);
        const n = S.diff.result && Array.isArray(S.diff.result.changes) ? S.diff.result.changes.length : 0;
        toast(`Diff selesai: ${n} perubahan aset.`, 'ok');
        await refreshStoredDiffs();
      } catch (err) {
        toast(err.message || 'Gagal menghitung diff.', 'error', 6000);
      }
    }, 'Membandingkan…');
  }

  function ensureDiffReportBox() {
    const resultEl = $('#diff-result');
    if (!resultEl) return null;
    let box = $('#diff-report-out');
    if (!box) {
      box = document.createElement('div');
      box.id = 'diff-report-out';
      box.className = 'import-result';
      box.style.marginTop = '12px';
      resultEl.parentNode.insertBefore(box, resultEl);
    }
    return box;
  }

  async function onDiffReport() {
    const btn = $('#diff-report-btn');
    const fromScan = intOr((($('#diff-from') || {}).value), 0);
    const toScan = intOr((($('#diff-to') || {}).value), 0);
    const format = (($('#diff-format') || {}).value) || 'html';
    const engagement = ((($('#diff-engagement') || {}).value) || '').trim();
    if (!fromScan || !toScan || fromScan === toScan) { toast('Pilih dua scan berbeda untuk laporan diff.', 'warn'); return; }
    const body = { from_scan: fromScan, to_scan: toScan, format };
    if (engagement) body.engagement = engagement;
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/diff/report', { method: 'POST', body });
        const rep = data.report || {};
        const box = ensureDiffReportBox();
        if (box) {
          box.innerHTML = `<div class="jwt-banner jwt-banner--ok">
            Laporan diff dibuat: <strong>${esc(rep.filename || '—')}</strong> (${esc(fmtBytes(rep.size || 0))}) ·
            <a href="${esc(rep.url || '#')}" target="_blank" rel="noopener">Buka</a> ·
            <a href="${esc(rep.url || '#')}?download=1" download="${esc(rep.filename || 'diff-report')}">Unduh</a>
          </div>`;
        }
        toast(`Laporan diff ${rep.filename || ''} berhasil dibuat.`, 'ok');
      } catch (err) {
        toast(err.message || 'Gagal membuat laporan diff.', 'error', 6000);
      }
    }, 'Menyusun…');
  }

  // ------------------------------------------------------------------------
  // Monitor & kanal notifikasi
  // ------------------------------------------------------------------------
  function channelTypeLabel(type) {
    const t = S.diff.channelTypes && S.diff.channelTypes[type];
    return (t && t.label) || type || '—';
  }

  function renderMonitorSchedStatus(status) {
    const el = $('#monitor-sched-status');
    if (!el) return;
    if (!status) { el.textContent = 'Status scheduler tidak tersedia'; return; }
    const parts = [];
    parts.push(status.running ? 'Scheduler aktif' : 'Scheduler tidak aktif');
    if (status.interval) parts.push(`interval ${status.interval}s`);
    parts.push(`${intOr(status.ticks, 0)} tick`);
    if (status.last_tick) parts.push(`tick terakhir ${fmtWhen(status.last_tick)}`);
    if (status.last_error) parts.push(`error: ${String(status.last_error).slice(0, 120)}`);
    el.textContent = parts.join(' · ');
  }

  function monitorResultSummary(r) {
    if (!r) return '';
    const bits = [];
    if (r.error && !r.scan_id) return `Gagal: ${r.error}`;
    if (r.scan_id) bits.push(`scan #${r.scan_id}`);
    if (r.status) bits.push(`status ${r.status}`);
    if (r.previous_scan) bits.push(`pembanding #${r.previous_scan}`);
    if (r.diff_changes !== undefined) bits.push(`diff ${intOr(r.diff_changes, 0)} perubahan`);
    if (r.diff_relevant !== undefined) bits.push(`${intOr(r.diff_relevant, 0)} di atas ambang ${r.threshold || '—'}`);
    if (r.findings_alerted !== undefined) bits.push(`${intOr(r.findings_alerted, 0)} temuan baru`);
    const alerts = Array.isArray(r.alerts) ? r.alerts : [];
    if (alerts.length) {
      const okN = alerts.filter((a) => a.ok).length;
      bits.push(`alert terkirim ${okN}/${alerts.length}`);
      const fails = alerts.filter((a) => !a.ok).map((a) => `${a.name || a.type || 'kanal'}: ${a.error || a.status || 'gagal'}`);
      if (fails.length) bits.push(`gagal → ${fails.join('; ')}`);
    }
    if (r.error) bits.push(`catatan: ${r.error}`);
    return bits.join(' · ') || 'Selesai tanpa rincian.';
  }

  function renderMonitorList() {
    const host = $('#monitor-list');
    if (!host) return;
    const items = S.diff.monitors || [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Belum ada monitor. Tambahkan monitor untuk menjalankan scan berkala dan mengirim alert saat ada perubahan aset atau temuan baru.</p>';
      return;
    }
    host.innerHTML = items.map((m) => {
      const id = intOr(m.id, 0);
      const enabled = Boolean(m.enabled);
      const channels = Array.isArray(m.channels_list) && m.channels_list.length ? m.channels_list.join(', ') : '—';
      const meta1 = `profil ${m.profile || '—'} · interval ${m.interval || '—'} · ambang ${m.notify_severity || '—'}`;
      const meta2 = `target ${m.target || m.engagement || '—'} · kanal ${channels}`;
      const meta3 = `terakhir ${fmtWhen(m.last_run_at)}${m.last_status ? ` (${m.last_status})` : ''} · berikutnya ${fmtWhen(m.next_run_at)}${m.last_scan_id ? ` · scan #${m.last_scan_id}` : ''}`;
      let last = '';
      if (S.diff.lastResult && Number(S.diff.lastResult.monitor_id) === id) {
        last = `<div class="alert-result">${esc(monitorResultSummary(S.diff.lastResult))}</div>`;
      }
      return `<div class="monitor-card ${enabled ? '' : 'is-disabled'}" data-monitor-id="${id}">
        <div class="monitor-card__body">
          <span class="monitor-card__name">${esc(m.engagement || '—')}</span>
          <span class="monitor-card__meta">${esc(meta1)}</span>
          <span class="monitor-card__meta">${esc(meta2)}</span>
          <span class="monitor-card__meta">${esc(meta3)}</span>
        </div>
        <div class="monitor-card__side">
          <span class="status-tag ${enabled ? 'status-tag--on' : 'status-tag--off'}">${enabled ? 'AKTIF' : 'NONAKTIF'}</span>
          <div class="monitor-card__actions">
            <button type="button" class="btn btn--ghost btn--xs" data-act="mon-toggle" data-id="${id}" data-enabled="${enabled ? '0' : '1'}">${enabled ? 'Nonaktifkan' : 'Aktifkan'}</button>
            <button type="button" class="btn btn--secondary btn--xs" data-act="mon-run" data-id="${id}">Jalankan</button>
            <button type="button" class="btn btn--danger-ghost btn--xs" data-act="mon-del" data-id="${id}">Hapus</button>
          </div>
        </div>
        ${last}
      </div>`;
    }).join('');
  }

  function renderChannelCheckboxes() {
    const host = $('#mon-channels');
    if (!host) return;
    const prev = new Set(Array.from(host.querySelectorAll('input[type="checkbox"]:checked')).map((i) => i.value));
    const channels = S.diff.channels || [];
    if (!channels.length) {
      host.innerHTML = '<span class="field-hint">Belum ada kanal notifikasi. Tambahkan kanal terlebih dahulu di panel sebelah.</span>';
      return;
    }
    host.innerHTML = channels.map((c) => {
      const name = c.name || String(c.id);
      return `<label class="channel-check"><input type="checkbox" value="${esc(name)}" ${prev.has(name) ? 'checked' : ''}> <span>${esc(name)} · ${esc(channelTypeLabel(c.type))}</span></label>`;
    }).join('');
  }

  function renderChannelList() {
    const host = $('#channel-list');
    if (!host) return;
    const items = S.diff.channels || [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Belum ada kanal notifikasi. Tambahkan Telegram, Discord, Slack, webhook, atau SMTP untuk menerima alert monitor.</p>';
      return;
    }
    host.innerHTML = items.map((c) => {
      const id = intOr(c.id, 0);
      const enabled = Boolean(c.enabled);
      const cfg = c.config && typeof c.config === 'object' ? c.config : {};
      const cfgText = Object.keys(cfg).map((k) => {
        const v = cfg[k];
        return `${k}=${v && typeof v === 'object' ? safeJson(v, 0) : String(v)}`;
      }).join(' · ');
      return `<div class="monitor-card ${enabled ? '' : 'is-disabled'}" data-channel-id="${id}">
        <div class="monitor-card__body">
          <span class="monitor-card__name">${esc(c.name || c.type || 'kanal')}</span>
          <span class="monitor-card__meta">${esc(channelTypeLabel(c.type))} · ${c.configured ? 'terkonfigurasi' : 'konfigurasi belum lengkap'} · ${enabled ? 'aktif' : 'nonaktif'}</span>
          ${cfgText ? `<span class="monitor-card__meta">${esc(cfgText)}</span>` : ''}
        </div>
        <div class="monitor-card__side">
          <span class="status-tag ${enabled ? 'status-tag--on' : 'status-tag--off'}">${enabled ? 'AKTIF' : 'NONAKTIF'}</span>
          <div class="monitor-card__actions">
            <button type="button" class="btn btn--ghost btn--xs" data-act="ch-toggle" data-id="${id}" data-enabled="${enabled ? '0' : '1'}">${enabled ? 'Nonaktifkan' : 'Aktifkan'}</button>
            <button type="button" class="btn btn--secondary btn--xs" data-act="ch-test" data-id="${id}">Tes</button>
            <button type="button" class="btn btn--danger-ghost btn--xs" data-act="ch-del" data-id="${id}">Hapus</button>
          </div>
        </div>
      </div>`;
    }).join('');
  }

  const CHANNEL_FIELDS = {
    telegram: [
      { name: 'bot_token', label: 'Bot token', type: 'password', required: true, placeholder: '123456:ABC-DEF…' },
      { name: 'chat_id', label: 'Chat ID', type: 'text', required: true, placeholder: '-1001234567890' },
    ],
    discord: [
      { name: 'webhook_url', label: 'Webhook URL', type: 'password', required: true, wide: true, placeholder: 'https://discord.com/api/webhooks/…' },
    ],
    slack: [
      { name: 'webhook_url', label: 'Webhook URL', type: 'password', required: true, wide: true, placeholder: 'https://hooks.slack.com/services/…' },
    ],
    webhook: [
      { name: 'url', label: 'URL webhook', type: 'url', required: true, wide: true, placeholder: 'https://alerts.example.com/hook' },
      { name: 'secret', label: 'Secret HMAC (opsional)', type: 'password', wide: true, placeholder: 'opsional — untuk tanda tangan permintaan' },
    ],
    smtp: [
      { name: 'host', label: 'Host SMTP', type: 'text', required: true, placeholder: 'smtp.example.com' },
      { name: 'port', label: 'Port', type: 'number', default: '587', placeholder: '587' },
      { name: 'username', label: 'Username', type: 'text', placeholder: 'opsional' },
      { name: 'password', label: 'Password', type: 'password', placeholder: 'opsional' },
      { name: 'from', label: 'Pengirim (From)', type: 'text', required: true, placeholder: 'goodseye@example.com' },
      { name: 'to', label: 'Penerima (To)', type: 'text', required: true, placeholder: 'soc@example.com' },
      { name: 'tls', label: 'Gunakan STARTTLS', type: 'checkbox', default: true, wide: true },
    ],
  };

  function channelFieldHtml(spec) {
    const id = `chf-${spec.name}`;
    const req = spec.required ? ' <span class="req-mark" aria-hidden="true">*</span>' : '';
    const style = spec.wide ? ' style="grid-column:1 / -1"' : '';
    if (spec.type === 'checkbox') {
      return `<div class="field field--checkcol"${style}>
        <label class="check" for="${esc(id)}"><input id="${esc(id)}" type="checkbox" data-ch-field="${esc(spec.name)}" ${spec.default ? 'checked' : ''}> <span>${esc(spec.label)}${req}</span></label>
      </div>`;
    }
    const input = `<input id="${esc(id)}" type="${esc(spec.type || 'text')}" data-ch-field="${esc(spec.name)}" value="${esc(spec.default || '')}" placeholder="${esc(spec.placeholder || '')}" autocomplete="off" spellcheck="false" ${spec.required ? 'required' : ''}>`;
    return `<div class="field"${style}><label for="${esc(id)}">${esc(spec.label)}${req}</label>${input}</div>`;
  }

  function renderChannelFields(type) {
    const host = $('#ch-fields');
    if (!host) return;
    const specs = CHANNEL_FIELDS[type] || [];
    host.innerHTML = specs.length ? `<div class="field-row">${specs.map(channelFieldHtml).join('')}</div>` : '';
  }

  function setupChannelTypeSelect() {
    const sel = $('#ch-type');
    if (!sel) return;
    const types = Object.keys(S.diff.channelTypes || {});
    const list = types.length ? types : Object.keys(CHANNEL_FIELDS);
    const prev = sel.value;
    sel.innerHTML = list.map((t) => `<option value="${esc(t)}">${esc(channelTypeLabel(t))}</option>`).join('');
    if (prev && list.includes(prev)) sel.value = prev;
    const host = $('#ch-fields');
    if (!host || !host.children.length) renderChannelFields(sel.value || list[0]);
  }

  function collectChannelConfig(type) {
    const specs = CHANNEL_FIELDS[type] || [];
    const cfg = {};
    for (const spec of specs) {
      const el = $(`#ch-fields [data-ch-field="${spec.name}"]`);
      if (!el) continue;
      if (spec.type === 'checkbox') { cfg[spec.name] = Boolean(el.checked); continue; }
      const raw = String(el.value || '').trim();
      if (!raw) {
        if (spec.required) throw new Error(`Field "${spec.label}" wajib diisi.`);
        continue;
      }
      if (spec.type === 'number') {
        const n = Number(raw);
        if (!Number.isFinite(n) || n <= 0) throw new Error(`Field "${spec.label}" harus berupa angka positif.`);
        cfg[spec.name] = Math.round(n);
      } else {
        cfg[spec.name] = raw;
      }
    }
    return cfg;
  }

  async function loadMonitorsAndChannels() {
    const [mon, chans] = await Promise.all([api('/api/monitors'), api('/api/notifications/channels')]);
    S.diff.monitors = Array.isArray(mon.monitors) ? mon.monitors : [];
    S.diff.status = mon.status || null;
    S.diff.channels = Array.isArray(chans.channels) ? chans.channels : [];
    S.diff.channelTypes = (chans.types && typeof chans.types === 'object') ? chans.types : (S.diff.channelTypes || {});
    renderMonitorSchedStatus(S.diff.status);
    renderMonitorList();
    renderChannelList();
    renderChannelCheckboxes();
    setupChannelTypeSelect();
  }

  async function onMonitorSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const engEl = $('#mon-engagement');
    const targetEl = $('#mon-target');
    const profileEl = $('#mon-profile');
    const intervalEl = $('#mon-interval');
    const sevEl = $('#mon-severity');
    const engagement = ((engEl || {}).value || '').trim();
    const target = ((targetEl || {}).value || '').trim();
    const profile = (profileEl || {}).value || '';
    const interval = ((intervalEl || {}).value || '').trim();
    const notifySeverity = (sevEl || {}).value || 'medium';
    if (!engagement) { toast('Engagement monitor wajib diisi.', 'warn'); if (engEl) engEl.focus(); return; }
    if (!profile) { toast('Profil monitor tidak tersedia.', 'warn'); return; }
    if (!interval) { toast('Interval monitor wajib diisi (mis. 30m, 12h, 7d).', 'warn'); if (intervalEl) intervalEl.focus(); return; }
    const channels = $$('#mon-channels input[type="checkbox"]:checked').map((el) => el.value);
    const body = { engagement, profile, interval, notify_severity: notifySeverity, channels };
    if (target) body.target = target;
    await withBusy(btn, async () => {
      try {
        await api('/api/monitors', { method: 'POST', body });
        toast(`Monitor untuk "${engagement}" disimpan.`, 'ok');
        if (engEl) engEl.value = '';
        if (targetEl) targetEl.value = '';
        $$('#mon-channels input[type="checkbox"]').forEach((el) => { el.checked = false; });
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal menyimpan monitor.', 'error', 6000);
      }
    }, 'Menyimpan…');
  }

  async function toggleMonitor(id, enabled, btn) {
    await withBusy(btn, async () => {
      try {
        await api(`/api/monitors/${intOr(id, 0)}`, { method: 'PATCH', body: { enabled: Boolean(enabled) } });
        toast(enabled ? 'Monitor diaktifkan.' : 'Monitor dinonaktifkan.', 'ok');
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal memperbarui monitor.', 'error');
      }
    });
  }

  async function runMonitor(id, btn) {
    await withBusy(btn, async () => {
      try {
        const data = await api(`/api/monitors/${intOr(id, 0)}/run`, { method: 'POST', body: { notify: true, wait_timeout: 60 } });
        const result = data.result || {};
        S.diff.lastResult = result;
        const failed = !result.scan_id && result.error;
        toast(failed ? `Monitor gagal: ${result.error}` : `Monitor dijalankan · ${monitorResultSummary(result)}`, failed ? 'error' : 'ok', failed ? 7000 : 5600);
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal menjalankan monitor.', 'error', 6000);
      }
    }, 'Menjalankan…');
  }

  async function deleteMonitor(id) {
    const m = (S.diff.monitors || []).find((x) => intOr(x.id, 0) === intOr(id, 0));
    const ok = await openConfirm({
      title: 'Hapus monitor',
      message: m ? `Hapus monitor untuk engagement "${m.engagement}"? Riwayat scan dan alert tidak ikut dihapus.` : 'Hapus monitor ini?',
      okLabel: 'Hapus monitor',
    });
    if (!ok) return;
    try {
      await api(`/api/monitors/${intOr(id, 0)}`, { method: 'DELETE' });
      toast('Monitor dihapus.', 'ok');
      if (S.diff.lastResult && Number(S.diff.lastResult.monitor_id) === intOr(id, 0)) S.diff.lastResult = null;
      await loadMonitorsAndChannels();
    } catch (err) {
      toast(err.message || 'Gagal menghapus monitor.', 'error');
    }
  }

  async function runMonitorsDue(btn) {
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/monitors/run-due', { method: 'POST', body: { limit: 5, wait_timeout: 30 } });
        const results = Array.isArray(data.results) ? data.results : [];
        if (!results.length) {
          toast('Tidak ada monitor yang jatuh tempo saat ini.', 'info');
        } else {
          S.diff.lastResult = results[results.length - 1] || null;
          const okN = results.filter((r) => r.scan_id).length;
          toast(`${results.length} monitor dijalankan · ${okN} scan selesai.`, okN ? 'ok' : 'warn', 5200);
        }
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal menjalankan monitor yang jatuh tempo.', 'error', 6000);
      }
    }, 'Menjalankan…');
  }

  async function onChannelSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const nameEl = $('#ch-name');
    const typeEl = $('#ch-type');
    const name = ((nameEl || {}).value || '').trim();
    const type = (typeEl || {}).value || '';
    if (!name) { toast('Nama kanal wajib diisi.', 'warn'); if (nameEl) nameEl.focus(); return; }
    if (!type) { toast('Tipe kanal wajib dipilih.', 'warn'); return; }
    let config;
    try {
      config = collectChannelConfig(type);
    } catch (err) {
      toast(err.message || 'Lengkapi konfigurasi kanal.', 'warn');
      return;
    }
    await withBusy(btn, async () => {
      try {
        await api('/api/notifications/channels', { method: 'POST', body: { type, name, config } });
        toast(`Kanal "${name}" disimpan (konfigurasi terenkripsi).`, 'ok');
        if (nameEl) nameEl.value = '';
        renderChannelFields(type);
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal menyimpan kanal.', 'error', 6000);
      }
    }, 'Menyimpan…');
  }

  async function toggleChannel(id, enabled, btn) {
    await withBusy(btn, async () => {
      try {
        await api(`/api/notifications/channels/${intOr(id, 0)}/toggle`, { method: 'POST', body: { enabled: Boolean(enabled) } });
        toast(enabled ? 'Kanal diaktifkan.' : 'Kanal dinonaktifkan.', 'ok');
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal memperbarui kanal.', 'error');
      }
    });
  }

  async function testChannel(id, btn) {
    await withBusy(btn, async () => {
      try {
        const data = await api(`/api/notifications/channels/${intOr(id, 0)}/test`, { method: 'POST', body: {} });
        const r = data.result || {};
        const label = r.name || (S.diff.channels.find((c) => intOr(c.id, 0) === intOr(id, 0)) || {}).name || `kanal #${intOr(id, 0)}`;
        if (r.ok) toast(`Tes kanal "${label}" berhasil.`, 'ok', 4600);
        else toast(`Tes kanal "${label}" gagal: ${r.error || r.status || 'tidak diketahui'}`, 'error', 7000);
        await loadMonitorsAndChannels();
      } catch (err) {
        toast(err.message || 'Gagal menguji kanal.', 'error', 6000);
      }
    }, 'Menguji…');
  }

  async function deleteChannel(id) {
    const c = (S.diff.channels || []).find((x) => intOr(x.id, 0) === intOr(id, 0));
    const ok = await openConfirm({
      title: 'Hapus kanal notifikasi',
      message: c ? `Hapus kanal "${c.name}" (${channelTypeLabel(c.type)})? Konfigurasi terenkripsi kanal ini akan dibuang.` : 'Hapus kanal ini?',
      okLabel: 'Hapus kanal',
    });
    if (!ok) return;
    try {
      await api(`/api/notifications/channels/${intOr(id, 0)}`, { method: 'DELETE' });
      toast('Kanal dihapus.', 'ok');
      await loadMonitorsAndChannels();
    } catch (err) {
      toast(err.message || 'Gagal menghapus kanal.', 'error');
    }
  }

  // ------------------------------------------------------------------------
  // OOB
  // ------------------------------------------------------------------------
  function oobSessionTag(s) {
    if (s.closed) return '<span class="status-tag status-tag--off">DITUTUP</span>';
    if (s.registered) return '<span class="status-tag status-tag--on">TERDAFTAR</span>';
    return '<span class="status-tag status-tag--warn">MENUNGGU</span>';
  }

  function renderOobStatus() {
    const host = $('#oob-status');
    if (!host) return;
    const st = S.oob.status;
    if (!st) {
      host.innerHTML = '<p class="empty-note">Status OOB belum dimuat.</p>';
      return;
    }
    const sessions = Array.isArray(st.sessions) ? st.sessions : [];
    const latest = sessions[0] || null;
    const rows = [];
    rows.push({
      title: `Provider: ${st.provider || '—'}`,
      meta: `server ${st.server || '—'} · self-hosted ${st.self_hosted_url || '—'} · callback ${st.callback_base_url || '—'}`,
      val: st.provider === 'webhook' ? 'webhook kustom' : (st.provider || '—'),
    });
    rows.push({
      title: `${intOr(st.active_sessions, 0)} sesi aktif · ${intOr(st.interactions, 0)} interaksi`,
      meta: latest ? `sesi terbaru #${intOr(latest.id, 0)} · domain ${latest.domain || '—'} · berakhir ${fmtWhen(latest.expires_at)}` : 'Belum ada sesi OOB. Aktifkan OOB saat scan atau gunakan Uji callback.',
      val: latest ? (latest.url_pattern || latest.domain || '—') : '—',
    });
    if (latest && latest.url_pattern) {
      rows.push({
        title: 'Pola URL callback sesi terbaru',
        meta: `diganti dengan token probe unik tiap request · provider ${latest.provider || st.provider || '—'}`,
        val: latest.url_pattern,
      });
    }
    host.innerHTML = rows.map((r) => `<div class="oob-row">
      <div class="oob-row__body">
        <span class="oob-row__title">${esc(r.title)}</span>
        <span class="oob-row__meta">${esc(r.meta)}</span>
        ${r.val && r.val !== '—' ? `<span class="oob-row__val">${esc(r.val)}</span>` : ''}
      </div>
    </div>`).join('');
  }

  function renderOobSessions() {
    const host = $('#oob-sessions');
    if (!host) return;
    const items = S.oob.sessions || [];
    if (!items.length) {
      host.innerHTML = `<p class="empty-note">${(($('#oob-show-closed') || {}).checked) ? 'Belum ada sesi OOB tercatat.' : 'Belum ada sesi OOB aktif. Aktifkan OOB pada profil scan atau tampilkan sesi ditutup.'}</p>`;
      return;
    }
    const rows = items.map((s) => {
      const id = intOr(s.id, 0);
      const selected = Number(S.oob.selected) === id;
      return `<tr class="${selected ? 'session-row-current' : ''}">
        <td class="cell-mono">#${id}</td>
        <td><span class="cell-strong">${esc(s.domain || '—')}</span><span class="cell-sub">${esc(s.url_pattern || '')}</span></td>
        <td><span class="pill pill--profile">${esc(s.provider || '—')}</span></td>
        <td>${oobSessionTag(s)}</td>
        <td class="cell-mono">${intOr(s.interaction_count, 0)}</td>
        <td class="cell-dim nowrap">${esc(fmtWhen(s.created_at))}</td>
        <td class="cell-dim nowrap">${esc(fmtWhen(s.expires_at))}</td>
        <td class="cell-actions">
          <button type="button" class="btn btn--secondary btn--xs" data-act="oob-pick" data-id="${id}">${selected ? 'Dipilih' : 'Pilih'}</button>
          ${s.closed ? '' : `<button type="button" class="btn btn--danger-ghost btn--xs" data-act="oob-close" data-id="${id}">Tutup</button>`}
        </td>
      </tr>`;
    }).join('');
    host.innerHTML = `<table class="data-table">
      <thead><tr><th>ID</th><th>Domain / Pola URL</th><th>Provider</th><th>Status</th><th>Interaksi</th><th>Dibuat</th><th>Kedaluwarsa</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  }

  function renderOobInteractions() {
    const host = $('#oob-interactions');
    if (!host) return;
    const items = S.oob.interactions || [];
    const filterOn = Boolean((($('#oob-session-filter') || {}).checked));
    if (!items.length) {
      host.className = 'interaction-list empty-note';
      host.textContent = filterOn && S.oob.selected
        ? `Belum ada interaksi untuk sesi #${S.oob.selected}.`
        : 'Belum ada interaksi OOB yang diterima. Callback dari target akan tampil di sini.';
      return;
    }
    host.className = 'interaction-list';
    host.innerHTML = items.map((it) => {
      const raw = typeof it.raw === 'string' ? it.raw : safeJson(it.raw || {});
      const metaParts = [fmtWhen(it.created_at)];
      if (it.source_ip) metaParts.push(`sumber ${it.source_ip}`);
      if (it.oob_session_id) metaParts.push(`sesi #${it.oob_session_id}`);
      if (it.probe_token) metaParts.push(`token ${it.probe_token}`);
      return `<div class="interaction">
        <div class="interaction__head">
          <span class="interaction__proto">${esc(it.protocol || 'unknown')}</span>
          <span class="interaction__meta">${esc(metaParts.join(' · '))}</span>
        </div>
        <pre class="interaction__raw">${esc(raw)}</pre>
      </div>`;
    }).join('');
  }

  async function loadOob() {
    const showClosed = Boolean((($('#oob-show-closed') || {}).checked));
    const filterEl = $('#oob-session-filter');
    const [statusData, sessionsData] = await Promise.all([
      api('/api/oob/status'),
      api(`/api/oob/sessions${showClosed ? '?all=1' : ''}`),
    ]);
    S.oob.status = statusData.status || null;
    S.oob.sessions = Array.isArray(sessionsData.sessions) ? sessionsData.sessions : [];
    // Rekonsiliasi sesi terpilih dengan daftar yang baru dimuat.
    const selectedId = intOr(S.oob.selected, 0);
    const exists = selectedId && S.oob.sessions.some((s) => intOr(s.id, 0) === selectedId);
    if (S.oob.selected !== null && !exists) S.oob.selected = null;
    if (filterEl && filterEl.checked && !S.oob.selected) {
      const first = S.oob.sessions.find((s) => !s.closed) || S.oob.sessions[0];
      if (first) S.oob.selected = intOr(first.id, 0);
      else { filterEl.checked = false; toast('Belum ada sesi OOB untuk difilter.', 'info'); }
    }
    const useFilter = Boolean(filterEl && filterEl.checked && S.oob.selected);
    const interQ = useFilter ? `?session_id=${intOr(S.oob.selected, 0)}` : '';
    const interData = await api(`/api/oob/interactions${interQ}`);
    S.oob.interactions = Array.isArray(interData.interactions) ? interData.interactions : [];
    renderOobStatus();
    renderOobSessions();
    renderOobInteractions();
  }

  async function oobPick(id) {
    S.oob.selected = intOr(id, 0);
    const filterEl = $('#oob-session-filter');
    if (filterEl) filterEl.checked = true;
    await loadOob();
    const host = $('#oob-interactions');
    if (host && typeof host.scrollIntoView === 'function') host.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function oobClose(id) {
    const sid = intOr(id, 0);
    const ok = await openConfirm({
      title: 'Tutup sesi OOB',
      message: `Tutup sesi OOB #${sid}? Callback baru untuk sesi ini tidak akan diterima lagi.`,
      okLabel: 'Tutup sesi',
      danger: false,
    });
    if (!ok) return;
    try {
      await api(`/api/oob/sessions/${sid}/close`, { method: 'POST', body: {} });
      toast(`Sesi OOB #${sid} ditutup.`, 'ok');
      if (Number(S.oob.selected) === sid) S.oob.selected = null;
      const showClosed = Boolean((($('#oob-show-closed') || {}).checked));
      const filterEl = $('#oob-session-filter');
      if (!showClosed && filterEl && filterEl.checked && !S.oob.selected) filterEl.checked = false;
      await loadOob();
    } catch (err) {
      toast(err.message || 'Gagal menutup sesi OOB.', 'error');
    }
  }

  async function onOobTest(btn) {
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/oob/test', { method: 'POST', body: {} });
        const r = data.result || {};
        if (r.provider) {
          toast(`Callback ${r.provider} aktif · domain ${r.domain || '—'} · pola ${r.url_pattern || '—'}`, 'ok', 6000);
        } else {
          toast('Uji callback selesai.', 'ok');
        }
        await loadOob();
      } catch (err) {
        toast(err.message || 'Uji callback OOB gagal.', 'error', 7000);
      }
    }, 'Menguji…');
  }

  async function onOobFilterChange() {
    const filterEl = $('#oob-session-filter');
    if (filterEl && filterEl.checked && !S.oob.selected) {
      const first = (S.oob.sessions || []).find((s) => !s.closed) || (S.oob.sessions || [])[0];
      if (first) S.oob.selected = intOr(first.id, 0);
      else filterEl.checked = false;
    }
    await loadOob();
  }

  // ------------------------------------------------------------------------
  // Laporan
  // ------------------------------------------------------------------------
  function reportLinkBtns(rep) {
    const url = rep.url || '#';
    const fname = rep.filename || rep.name || 'report';
    return `<a class="btn btn--ghost btn--xs" href="${esc(url)}" target="_blank" rel="noopener">Buka</a>
      <a class="btn btn--ghost btn--xs" href="${esc(url)}?download=1" download="${esc(fname)}">Unduh</a>`;
  }

  function renderReports() {
    const host = $('#report-list');
    if (!host) return;
    const items = S.reports || [];
    let html = '';
    if (S.reportLast) {
      const r = S.reportLast;
      html += `<div class="jwt-banner jwt-banner--ok">Laporan terbaru: <strong>${esc(r.filename || '—')}</strong> (${esc(fmtBytes(r.size || 0))}) · ${reportLinkBtns(r)}</div>`;
    }
    if (!items.length) {
      html += '<p class="empty-note">Belum ada berkas laporan. Pilih scan lalu klik Bangun laporan.</p>';
    } else {
      html += items.map((r) => `<div class="report-item">
        <div class="report-item__body">
          <span class="report-item__name">${esc(r.name || r.filename || '—')}</span>
          <span class="report-item__meta">${esc(String(r.format || '').toUpperCase() || '—')} · ${esc(fmtBytes(r.size || 0))} · ${esc(fmtFull(r.created_at))}</span>
        </div>
        <div class="report-item__actions">${reportLinkBtns(r)}</div>
      </div>`).join('');
    }
    host.innerHTML = html;
  }

  async function loadReports() {
    const [repData, scanData] = await Promise.all([
      api('/api/reports?limit=100'),
      api('/api/scans?limit=200'),
    ]);
    S.reports = Array.isArray(repData.reports) ? repData.reports : [];
    const scans = Array.isArray(scanData.scans) ? scanData.scans : [];
    const sel = $('#report-scan');
    if (sel) {
      const prev = sel.value;
      const ids = new Set(scans.map((s) => String(intOr(s.id, 0))));
      let want = ids.has(prev) ? prev : '';
      if (!want && S.reportPreselect && ids.has(String(intOr(S.reportPreselect, 0)))) want = String(intOr(S.reportPreselect, 0));
      if (!want && scans.length) want = String(intOr(scans[0].id, 0));
      S.reportPreselect = null;
      sel.innerHTML = scans.length
        ? scans.map((s) => `<option value="${intOr(s.id, 0)}" ${String(intOr(s.id, 0)) === want ? 'selected' : ''}>#${intOr(s.id, 0)} · ${esc(s.target || '—')} · ${esc(s.profile || '—')}</option>`).join('')
        : '<option value="">Belum ada scan</option>';
      if (want && ids.has(want)) sel.value = want;
    }
    renderReports();
  }

  async function onReportSubmit(ev) {
    ev.preventDefault();
    const btn = $('#report-submit');
    const scanId = intOr((($('#report-scan') || {}).value), 0);
    const format = (($('#report-format') || {}).value) || 'html';
    if (!scanId) { toast('Pilih scan yang akan dijadikan laporan.', 'warn'); return; }
    const body = {
      scan_id: scanId,
      format,
      include_assets: Boolean((($('#report-assets') || {}).checked)),
      include_diff: Boolean((($('#report-diff') || {}).checked)),
    };
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/reports', { method: 'POST', body });
        const rep = data.report || {};
        S.reportLast = rep;
        toast(`Laporan ${rep.filename || ''} dibuat (${fmtBytes(rep.size || 0)}).`, 'ok', 5200);
        await loadReports();
      } catch (err) {
        toast(err.message || 'Gagal membuat laporan.', 'error', 6000);
      }
    }, 'Menyusun…');
  }

  // ------------------------------------------------------------------------
  // Template
  // ------------------------------------------------------------------------
  function templateErrorItems(errors) {
    const out = [];
    if (!errors) return out;
    if (Array.isArray(errors)) {
      errors.forEach((e) => { if (e !== null && e !== undefined && String(e).trim()) out.push(String(e)); });
      return out;
    }
    if (typeof errors === 'string') {
      if (errors.trim()) out.push(errors.trim());
      return out;
    }
    if (typeof errors === 'object') {
      Object.keys(errors).forEach((file) => {
        const val = errors[file];
        if (Array.isArray(val)) {
          val.forEach((e) => out.push(`${file}: ${e}`));
        } else if (val) {
          out.push(`${file}: ${val}`);
        }
      });
    }
    return out;
  }

  function renderTplErrors() {
    const host = $('#tpl-errors');
    if (!host) return;
    const items = templateErrorItems(S.templates.errors);
    if (!items.length) { host.hidden = true; host.innerHTML = ''; return; }
    host.hidden = false;
    host.innerHTML = `<strong>${items.length} masalah saat memuat template</strong><ul>${items.map((e) => `<li>${esc(e)}</li>`).join('')}</ul>`;
  }

  function renderTplList() {
    const host = $('#tpl-list');
    if (!host) return;
    const all = S.templates.items || [];
    const sevFilter = (($('#tpl-filter-sev') || {}).value) || '';
    const items = sevFilter ? all.filter((t) => normSev(t.severity) === sevFilter) : all;
    if (!all.length) {
      host.innerHTML = '<p class="empty-note">Belum ada template. Impor template YAML kustom lewat formulir di samping.</p>';
      return;
    }
    if (!items.length) {
      host.innerHTML = `<p class="empty-note">Tidak ada template dengan severity "${esc(sevFilter)}".</p>`;
      return;
    }
    host.innerHTML = items.map((t) => {
      const id = String(t.id || '');
      const enabled = t.enabled !== false;
      const tags = Array.isArray(t.tags) ? t.tags : [];
      const author = Array.isArray(t.author) ? t.author : (t.author ? [String(t.author)] : []);
      const meta = [`id ${id}`, `sumber ${t.source || 'builtin'}`];
      if (t.requests !== undefined) meta.push(`${intOr(t.requests, 0)} request`);
      if (t.intrusive) meta.push('INTRUSIVE');
      if (author.length) meta.push(`oleh ${author.join(', ')}`);
      if (t.cwe) meta.push(t.cwe);
      return `<div class="tpl-item ${enabled ? '' : 'is-disabled'}" data-template-id="${esc(id)}">
        <div class="tpl-item__body">
          <span class="tpl-item__name">${esc(t.name || id || '—')}</span>
          <span class="tpl-item__meta">${esc(meta.join(' · '))}</span>
          ${t.description ? `<span class="tpl-item__desc">${esc(t.description)}</span>` : ''}
          ${tags.length ? `<div class="tpl-tags">${tags.map((tag) => `<span class="pill">${esc(tag)}</span>`).join('')}</div>` : ''}
        </div>
        <div class="tpl-item__side">
          ${sevBadge(t.severity)}
          <button type="button" class="btn btn--xs ${enabled ? 'btn--ghost' : 'btn--secondary'}" data-act="tpl-toggle" data-id="${esc(id)}" data-enabled="${enabled ? '0' : '1'}">${enabled ? 'Nonaktifkan' : 'Aktifkan'}</button>
        </div>
      </div>`;
    }).join('');
  }

  async function loadTemplates() {
    const data = await api('/api/templates');
    S.templates.items = Array.isArray(data.templates) ? data.templates : [];
    S.templates.errors = data.errors || {};
    renderTplErrors();
    renderTplList();
  }

  async function toggleTemplate(id, enabled, btn) {
    await withBusy(btn, async () => {
      try {
        await api(`/api/templates/${encodeURIComponent(id)}/toggle`, { method: 'POST', body: { enabled: Boolean(enabled) } });
        toast(enabled ? `Template "${id}" diaktifkan.` : `Template "${id}" dinonaktifkan.`, 'ok');
        await loadTemplates();
      } catch (err) {
        toast(err.message || 'Gagal mengubah status template.', 'error');
      }
    });
  }

  function setTplImport(html) {
    const host = $('#tpl-import-result');
    if (host) host.innerHTML = html || '';
  }

  function renderTplValidation(data, errorsOverride) {
    const errors = Array.isArray(errorsOverride) ? errorsOverride : (Array.isArray(data && data.errors) ? data.errors : []);
    const valid = Boolean(data && (data.valid || data.ok)) && !errors.length;
    if (valid) {
      const tpl = (data && data.template) || {};
      const tags = Array.isArray(tpl.tags) ? tpl.tags.join(', ') : '';
      const bits = [`id ${tpl.id || '—'}`, `severity ${tpl.severity || '—'}`, `${intOr(tpl.requests, 0)} request`];
      if (tags) bits.push(`tag ${tags}`);
      setTplImport(`<div class="jwt-banner jwt-banner--ok">Template valid: <strong>${esc(tpl.name || tpl.id || '—')}</strong> · ${esc(bits.join(' · '))}</div>`);
    } else {
      setTplImport(`<div class="tpl-errors"><strong>Template tidak valid</strong><ul>${errors.map((e) => `<li>${esc(e)}</li>`).join('') || '<li>Alasan tidak diketahui.</li>'}</ul></div>`);
    }
    return valid;
  }

  async function onTplValidate(btn) {
    const text = ((($('#tpl-text') || {}).value) || '');
    if (!text.trim()) { toast('Isi YAML template terlebih dahulu.', 'warn'); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/templates/validate', { method: 'POST', body: { text } });
        renderTplValidation(data);
      } catch (err) {
        if (err instanceof ApiError && err.data && Array.isArray(err.data.errors)) {
          renderTplValidation(err.data, err.data.errors);
        } else {
          toast(err.message || 'Gagal memvalidasi template.', 'error', 6000);
        }
      }
    }, 'Memvalidasi…');
  }

  function normalizeTplImport(result) {
    if (result && Array.isArray(result.results)) {
      const entries = result.results.map((r) => {
        const ok = r && r.ok !== undefined ? Boolean(r.ok) : Boolean(r && r.id);
        return Object.assign({}, r || {}, {
          ok,
          errors: Array.isArray(r && r.errors) ? r.errors : (r && r.error ? [String(r.error)] : []),
        });
      });
      const imported = Number.isFinite(Number(result.imported)) ? intOr(result.imported, 0) : entries.filter((e) => e.ok).length;
      return { entries, imported };
    }
    if (result && typeof result === 'object') {
      const ok = result.ok !== undefined ? Boolean(result.ok) : Boolean(result.id);
      const errors = Array.isArray(result.errors) ? result.errors : (result.error ? [String(result.error)] : []);
      return { entries: [Object.assign({ file: result.path || result.filename || result.id || 'template' }, result, { ok, errors })], imported: ok ? 1 : 0 };
    }
    return { entries: [], imported: 0 };
  }

  function renderTplImportResult(result) {
    const norm = normalizeTplImport(result);
    const host = $('#tpl-import-result');
    if (!host) return norm;
    let html = '';
    if (norm.imported > 0) {
      const names = norm.entries.filter((e) => e.ok).map((e) => e.name || e.id || e.file).filter(Boolean);
      html += `<div class="jwt-banner jwt-banner--ok">${norm.imported} template berhasil diimpor${names.length ? `: ${esc(names.slice(0, 8).join(', '))}${names.length > 8 ? ', …' : ''}` : ''}.</div>`;
    }
    norm.entries.forEach((e) => {
      if (e.ok) {
        const bits = [];
        if (e.id) bits.push(`id ${e.id}`);
        if (e.severity) bits.push(`severity ${e.severity}`);
        const file = e.file || e.id || 'template';
        html += `<div class="tpl-import-ok">✓ <strong>${esc(e.name || e.id || file)}</strong> <span class="tpl-item__meta">${esc([file, ...bits].join(' · '))}</span></div>`;
      } else {
        const errs = Array.isArray(e.errors) && e.errors.length ? e.errors : ['Gagal mengimpor template.'];
        html += `<div class="tpl-errors"><strong>${esc(e.file || 'template')}</strong><ul>${errs.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>`;
      }
    });
    if (!norm.entries.length) html = '<div class="tpl-errors"><strong>Tidak ada template yang diproses.</strong></div>';
    host.innerHTML = html;
    return norm;
  }

  function tplImportToast(norm, what) {
    if (!norm || !norm.entries.length) { toast(`${what}: tidak ada template yang diproses.`, 'warn'); return; }
    if (norm.imported > 0 && norm.imported === norm.entries.length) {
      toast(`${norm.imported} template berhasil diimpor.`, 'ok');
    } else if (norm.imported > 0) {
      toast(`${norm.imported} dari ${norm.entries.length} template diimpor; sisanya gagal (lihat rincian).`, 'warn', 6000);
    } else {
      toast(`Impor gagal: ${norm.entries.length} template ditolak (lihat rincian).`, 'error', 6500);
    }
  }

  async function onTplSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const text = ((($('#tpl-text') || {}).value) || '');
    const filename = ((($('#tpl-filename') || {}).value) || 'template.yaml').trim() || 'template.yaml';
    if (!text.trim()) { toast('Isi YAML template wajib diisi.', 'warn'); const ta = $('#tpl-text'); if (ta) ta.focus(); return; }
    if (text.length > 512 * 1024) { toast('Template terlalu besar (maks 512 KB).', 'warn'); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/templates/import', { method: 'POST', body: { text, filename } });
        const norm = renderTplImportResult(data.result);
        tplImportToast(norm, 'Impor');
        if (norm.imported > 0) await loadTemplates();
      } catch (err) {
        renderTplImportResult({ ok: false, file: filename, errors: Array.isArray(err && err.data && err.data.errors) ? err.data.errors : [err.message || 'Impor gagal.'] });
        toast(err.message || 'Gagal mengimpor template.', 'error', 6500);
      }
    }, 'Mengimpor…');
  }

  function onTplZipChange(ev) {
    const input = ev.currentTarget;
    const file = input.files && input.files[0];
    if (!file) return;
    if (file.size > 1500000) {
      toast('Berkas zip terlalu besar untuk diunggah lewat panel (maks ±1,5 MB karena batas body 2 MB).', 'error', 6500);
      input.value = '';
      return;
    }
    const reader = new FileReader();
    reader.onerror = () => {
      toast('Gagal membaca berkas zip.', 'error');
      input.value = '';
    };
    reader.onload = async () => {
      const dataUrl = String(reader.result || '');
      input.disabled = true;
      try {
        const data = await api('/api/templates/import', { method: 'POST', body: { zip_base64: dataUrl } });
        const norm = renderTplImportResult(data.result);
        tplImportToast(norm, 'Impor zip');
        if (norm.imported > 0) await loadTemplates();
      } catch (err) {
        renderTplImportResult({ ok: false, file: file.name || 'arsip.zip', errors: [err.message || 'Impor zip gagal.'] });
        toast(err.message || 'Gagal mengimpor zip template.', 'error', 6500);
      } finally {
        input.disabled = false;
        input.value = '';
      }
    };
    reader.readAsDataURL(file);
  }

  async function onTplUrlSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const input = $('#tpl-url');
    const url = ((input || {}).value || '').trim();
    if (!url) { toast('URL template wajib diisi.', 'warn'); if (input) input.focus(); return; }
    if (!/^https?:\/\//i.test(url)) { toast('URL harus diawali http:// atau https://.', 'warn'); if (input) input.focus(); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/templates/import', { method: 'POST', body: { url } });
        const norm = renderTplImportResult(data.result);
        tplImportToast(norm, 'Impor URL');
        if (norm.imported > 0) {
          if (input) input.value = '';
          await loadTemplates();
        }
      } catch (err) {
        renderTplImportResult({ ok: false, file: url, errors: [err.message || 'Impor dari URL gagal.'] });
        toast(err.message || 'Gagal mengimpor template dari URL.', 'error', 6500);
      }
    }, 'Mengunduh…');
  }

  // ------------------------------------------------------------------------
  // Utilitas
  // ------------------------------------------------------------------------
  const UTIL_NAMES = ['encoder', 'jwt', 'hash', 'payloads', 'repeater', 'login', 'dork'];
  const HMAC_ALGOS = ['md5', 'sha1', 'sha256', 'sha384', 'sha512'];
  let payloadQTimer = null;

  function selectUtil(name, scroll = true) {
    const target = UTIL_NAMES.includes(name) ? name : 'encoder';
    const nav = $('#util-subnav');
    if (nav) $$('.subnav__btn[data-util]', nav).forEach((b) => b.classList.toggle('is-active', b.dataset.util === target));
    $$('.util-pane[data-util-pane]').forEach((p) => { p.hidden = p.dataset.utilPane !== target; });
    if (scroll && nav && typeof nav.scrollIntoView === 'function') nav.scrollIntoView({ behavior: 'smooth', block: 'start' });
    if (target === 'payloads') {
      ensurePayloads().catch((err) => toast(err.message || 'Gagal memuat daftar payload.', 'error'));
    }
    if (target === 'login') fillLoginWordlists();
  }

  function fillLoginWordlists() {
    const lists = Array.isArray(S.boot && S.boot.wordlists) ? S.boot.wordlists.slice() : [];
    [['#lt-userwl', 'usernames.txt'], ['#lt-passwl', 'passwords.txt']].forEach(([sel, preferred]) => {
      const el = $(sel);
      if (!el) return;
      const prev = el.value;
      let opts = lists;
      if (!opts.length) opts = [preferred];
      el.innerHTML = opts.map((w) => `<option value="${esc(w)}">${esc(w)}</option>`).join('');
      const want = prev && opts.includes(prev) ? prev : (opts.includes(preferred) ? preferred : opts[0]);
      el.value = want || '';
    });
  }

  function applyPayloadCategories() {
    const sel = $('#payload-category');
    if (!sel) return;
    const prev = sel.value;
    let cats = (S.meta && Array.isArray(S.meta.payload_categories)) ? S.meta.payload_categories.slice() : [];
    if (!cats.length && S.payloads.map && typeof S.payloads.map === 'object') {
      cats = Object.keys(S.payloads.map).map((id) => {
        const c = S.payloads.map[id] || {};
        return { id, label: c.label || id, count: Array.isArray(c.items) ? c.items.length : 0 };
      });
    }
    const html = ['<option value="">Semua kategori</option>'].concat(cats.map((c) => (
      `<option value="${esc(c.id)}">${esc(c.label || c.id)}${c.count !== undefined ? ` (${intOr(c.count, 0)})` : ''}</option>`
    ))).join('');
    sel.innerHTML = html;
    if (prev && cats.some((c) => String(c.id) === prev)) sel.value = prev;
    else if (prev) sel.value = '';
  }

  function applyUtilsMeta() {
    const m = S.meta;
    if (!m) return;
    const encSel = $('#enc-scheme');
    if (encSel) {
      const prev = encSel.value;
      const encs = Array.isArray(m.encodings) ? m.encodings : [];
      encSel.innerHTML = encs.map((e) => `<option value="${esc(e.id)}">${esc(e.label || e.id)}</option>`).join('');
      if (prev && encs.some((e) => e.id === prev)) encSel.value = prev;
      else if (encs.some((e) => e.id === 'base64')) encSel.value = 'base64';
    }
    const hashSel = $('#hash-algo');
    if (hashSel) {
      const prev = hashSel.value;
      const algos = (Array.isArray(m.hashes) ? m.hashes : []).filter((h) => HMAC_ALGOS.includes(h.id));
      hashSel.innerHTML = algos.map((h) => `<option value="${esc(h.id)}">${esc(h.label || h.id)}</option>`).join('');
      if (prev && algos.some((h) => h.id === prev)) hashSel.value = prev;
      else if (algos.some((h) => h.id === 'sha256')) hashSel.value = 'sha256';
    }
    const rpSel = $('#rp-method');
    if (rpSel) {
      const prev = rpSel.value;
      const methods = Array.isArray(m.http_methods) ? m.http_methods : ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'];
      rpSel.innerHTML = methods.map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join('');
      if (prev && methods.includes(prev)) rpSel.value = prev;
      else if (methods.includes('GET')) rpSel.value = 'GET';
    }
    const dorkSel = $('#util-dork-type');
    if (dorkSel) {
      const prev = dorkSel.value;
      const types = Array.isArray(m.dork_types) ? m.dork_types : ['domain', 'email', 'org', 'username'];
      dorkSel.innerHTML = types.map((x) => `<option value="${esc(x)}">${esc(x)}</option>`).join('');
      if (prev && types.includes(prev)) dorkSel.value = prev;
    }
    applyPayloadCategories();
    fillLoginWordlists();
    if (S.payloads.loaded) renderPayloads();
  }

  async function loadUtilsMeta(force = false) {
    if (S.meta && !force) { applyUtilsMeta(); return; }
    const data = await api('/api/utils/meta');
    S.meta = data;
    applyUtilsMeta();
  }

  async function runEncoder(mode) {
    const decode = mode === 'decode';
    const dataEl = $('#enc-data');
    const schemeEl = $('#enc-scheme');
    const outEl = $('#enc-output');
    const btn = decode ? $('#enc-decode-btn') : $('#enc-encode-btn');
    const data = (dataEl && dataEl.value) || '';
    const scheme = (schemeEl && schemeEl.value) || 'base64';
    if (!data) {
      toast(decode ? 'Masukkan teks ter-encode yang akan didekode.' : 'Masukkan teks yang akan di-encode.', 'warn');
      if (dataEl) dataEl.focus();
      return;
    }
    await withBusy(btn, async () => {
      try {
        const res = await api(decode ? '/api/utils/decode' : '/api/utils/encode', { method: 'POST', body: { data, scheme } });
        if (outEl) outEl.value = res.result === undefined || res.result === null ? '' : String(res.result);
      } catch (err) {
        toast(err.message || 'Transformasi gagal.', 'error', 6000);
      }
    }, decode ? 'Mendekode…' : 'Meng-encode…');
  }

  async function runEncoderAll(mode) {
    const encodeAll = mode !== 'decode';
    const dataEl = $('#enc-data');
    const host = $('#enc-all-result');
    const btn = encodeAll ? $('#enc-all-btn') : $('#enc-decode-all-btn');
    const data = (dataEl && dataEl.value) || '';
    if (!data) {
      toast('Masukkan teks terlebih dahulu.', 'warn');
      if (dataEl) dataEl.focus();
      return;
    }
    await withBusy(btn, async () => {
      try {
        const res = await api(encodeAll ? '/api/utils/encode-all' : '/api/utils/decode-all', { method: 'POST', body: { data } });
        const results = res.results || {};
        const labels = {};
        ((S.meta && S.meta.encodings) || []).forEach((e) => { labels[e.id] = e.label || e.id; });
        const rows = Object.keys(results).map((scheme) => {
          const r = results[scheme] || {};
          return { label: labels[scheme] || scheme, value: r.value, error: r.error, ok: r.ok !== false };
        });
        if (host) {
          host.className = 'kv-result';
          renderKvRows(host, rows);
        }
      } catch (err) {
        toast(err.message || 'Gagal memproses semua skema.', 'error', 6000);
      }
    }, 'Memproses…');
  }

  function jwtTimeText(value) {
    if (typeof value !== 'number' || !Number.isFinite(value)) return '';
    const d = new Date(value * 1000);
    if (Number.isNaN(d.getTime())) return '';
    return `${fmtFull(d)} (${value})`;
  }

  function jwtPartBlock(title, obj, copyValue) {
    const text = typeof obj === 'string' ? obj : safeJson(obj, 2);
    const copy = copyValue
      ? `<button type="button" class="kv-copy" data-act="copy" data-copy="${esc(copyValue)}">Salin</button>` : '';
    return `<div class="jwt-part">
      <div class="jwt-part__head"><span>${esc(title)}</span>${copy}</div>
      <pre class="pre-raw">${esc(text || '—')}</pre>
    </div>`;
  }

  function renderJwtResult(r) {
    const host = $('#jwt-result');
    if (!host) return;
    if (!r || typeof r !== 'object') {
      host.innerHTML = '<p class="empty-note">Tidak ada hasil inspeksi.</p>';
      return;
    }
    let html = '';
    if (r.valid) {
      const bits = [];
      if (r.alg) bits.push(`alg ${r.alg}`);
      if (r.parts) bits.push(`${intOr(r.parts, 0)} segmen`);
      html += `<div class="jwt-banner jwt-banner--ok">Struktur JWT dapat didekode${bits.length ? ` · ${esc(bits.join(' · '))}` : ''}. Signature tidak diverifikasi.</div>`;
      html += jwtPartBlock('Header', r.header || {});
      html += jwtPartBlock('Payload', r.payload || {});
      const sigText = r.signature ? r.signature : '(kosong)';
      html += jwtPartBlock('Signature (tidak diverifikasi)', sigText);
      const issues = Array.isArray(r.issues) ? r.issues : [];
      if (issues.length) {
        html += `<div class="rp-section-title">Temuan (${issues.length})</div><div class="jwt-issues">${issues.map((it) => {
          const sev = normSev(it.severity);
          const metaBits = [];
          if (it.code) metaBits.push(it.code);
          if (it.cwe) metaBits.push(it.cwe);
          if (it.cvss !== null && it.cvss !== undefined && it.cvss !== '') metaBits.push(`CVSS ${it.cvss}`);
          return `<div class="jwt-issue" style="--sev-color:${SEV_COLORS[sev]}">
            <div class="jwt-issue__head">${sevBadge(sev)}<span class="jwt-issue__title">${esc(it.title || it.code || 'Temuan')}</span></div>
            ${it.detail ? `<div class="jwt-issue__detail">${esc(it.detail)}</div>` : ''}
            ${metaBits.length ? `<div class="jwt-issue__meta">${esc(metaBits.join(' · '))}</div>` : ''}
          </div>`;
        }).join('')}</div>`;
      } else {
        html += '<div class="jwt-banner">Tidak ada temuan keamanan tambahan dari pola klaim yang diperiksa.</div>';
      }
      const info = r.info || {};
      const cells = [];
      cells.push({ label: 'alg', value: info.alg || r.alg || '—', mono: true });
      if (info.typ) cells.push({ label: 'typ', value: info.typ, mono: true });
      if (info.kid !== null && info.kid !== undefined && info.kid !== '') cells.push({ label: 'kid', value: info.kid, mono: true });
      cells.push({ label: 'klaim', value: Array.isArray(info.claims) && info.claims.length ? info.claims.join(', ') : '—', mono: true });
      cells.push({ label: 'signature ada', value: info.signature_present ? 'ya' : 'tidak' });
      const expText = jwtTimeText(info.exp);
      if (expText) cells.push({ label: 'exp', value: expText, mono: true });
      const iatText = jwtTimeText(info.iat);
      if (iatText) cells.push({ label: 'iat', value: iatText, mono: true });
      const nbfText = jwtTimeText(info.nbf);
      if (nbfText) cells.push({ label: 'nbf', value: nbfText, mono: true });
      if (info.expires_in_seconds !== null && info.expires_in_seconds !== undefined) {
        const secs = Number(info.expires_in_seconds);
        cells.push({ label: 'sisa berlaku', value: `${secs >= 0 ? '' : 'kedaluwarsa '}${fmtDuration(Math.abs(secs))}` });
      }
      if (info.iss) cells.push({ label: 'iss', value: info.iss, mono: true });
      if (info.aud !== null && info.aud !== undefined && info.aud !== '') cells.push({ label: 'aud', value: typeof info.aud === 'string' ? info.aud : safeJson(info.aud, 0), mono: true });
      if (info.sub !== null && info.sub !== undefined && info.sub !== '') cells.push({ label: 'sub', value: info.sub, mono: true });
      if (info.sensitive_claims && typeof info.sensitive_claims === 'object' && Object.keys(info.sensitive_claims).length) {
        cells.push({ label: 'klaim sensitif', value: safeJson(info.sensitive_claims, 0), mono: true });
      }
      html += `<div class="rp-section-title">Ringkasan</div>${kvCells(cells)}`;
    } else {
      html += `<div class="jwt-banner jwt-banner--bad">Token tidak dapat didekode${r.error ? `: ${esc(r.error)}` : '.'}</div>`;
      const cells = [
        { label: 'segmen', value: `${intOr(r.parts, 0)} segmen`, mono: true },
        { label: 'valid', value: 'tidak' },
      ];
      if (r.error) cells.push({ label: 'error', value: r.error, mono: true });
      html += kvCells(cells);
    }
    host.innerHTML = html;
  }

  async function onJwtInspect(btn) {
    const token = (((($('#jwt-token') || {}).value) || '')).trim();
    if (!token) { toast('Tempel token JWT terlebih dahulu.', 'warn'); const el = $('#jwt-token'); if (el) el.focus(); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/utils/jwt/inspect', { method: 'POST', body: { token } });
        renderJwtResult(data.result || null);
      } catch (err) {
        toast(err.message || 'Gagal menginspeksi JWT.', 'error', 6000);
      }
    }, 'Menginspeksi…');
  }

  async function onHashCompute(btn) {
    const textEl = $('#hash-text');
    const text = (textEl && textEl.value) || '';
    if (!text) { toast('Masukkan teks yang akan di-hash.', 'warn'); if (textEl) textEl.focus(); return; }
    const keyEl = $('#hash-key');
    const key = (keyEl && keyEl.value) || '';
    const algoEl = $('#hash-algo');
    const body = { text };
    if (key) {
      body.key = key;
      body.algorithm = (algoEl && algoEl.value) || 'sha256';
    }
    const host = $('#hash-result');
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/utils/hash', { method: 'POST', body });
        const hashes = data.hashes || {};
        const labels = {};
        ((S.meta && S.meta.hashes) || []).forEach((h) => { labels[h.id] = h.label || h.id; });
        const rows = [];
        Object.keys(hashes).forEach((id) => rows.push({ label: labels[id] || id, value: hashes[id] }));
        if (data.hmac) rows.push({ label: `HMAC-${String(data.hmac_algorithm || body.algorithm || '').toUpperCase()} (kunci)`, value: data.hmac });
        if (host) {
          host.className = 'kv-result';
          renderKvRows(host, rows);
        }
      } catch (err) {
        toast(err.message || 'Gagal menghitung hash.', 'error', 6000);
      }
    }, 'Menghitung…');
  }

  async function onHashIdentify(btn) {
    const valueEl = $('#hash-identify-value');
    const value = (((valueEl && valueEl.value) || '')).trim();
    if (!value) { toast('Masukkan nilai hash yang akan diidentifikasi.', 'warn'); if (valueEl) valueEl.focus(); return; }
    const host = $('#hash-identify-result');
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/utils/hash/identify', { method: 'POST', body: { value } });
        const r = data.result || {};
        const rows = [{ label: 'Panjang nilai', value: `${intOr(r.value_length, value.length)} karakter`, copy: false }];
        const cands = Array.isArray(r.candidates) ? r.candidates : [];
        if (cands.length) {
          cands.forEach((c) => {
            rows.push({
              label: `${c.name || 'kandidat'} · keyakinan ${c.confidence || '—'}`,
              value: c.note || '—',
              copy: false,
            });
          });
        } else {
          rows.push({ label: 'Kandidat', value: r.note || 'Tidak ada algoritma yang cocok dengan pola panjang/karakter nilai ini.', copy: false });
        }
        if (r.note && cands.length) rows.push({ label: 'Catatan', value: r.note, copy: false });
        if (host) renderKvRows(host, rows);
      } catch (err) {
        toast(err.message || 'Gagal mengidentifikasi hash.', 'error', 6000);
      }
    }, 'Mengidentifikasi…');
  }

  async function ensurePayloads(force = false) {
    if (S.payloads.loaded && !force) { renderPayloads(); return S.payloads.map; }
    const data = await api('/api/utils/payloads');
    S.payloads.map = data.categories_map || {};
    S.payloads.loaded = true;
    applyPayloadCategories();
    renderPayloads();
    return S.payloads.map;
  }

  function renderPayloads() {
    const host = $('#payload-list');
    if (!host) return;
    const map = S.payloads.map;
    if (!S.payloads.loaded || !map) {
      host.innerHTML = '<p class="empty-note">Muat daftar payload untuk mulai menjelajah cheatsheet.</p>';
      return;
    }
    const cat = (($('#payload-category') || {}).value) || '';
    const q = ((((($('#payload-q') || {}).value) || ''))).trim().toLowerCase();
    const cats = Object.keys(map);
    const chosen = cat && map[cat] ? [cat] : cats;
    const items = [];
    chosen.forEach((cid) => {
      const c = map[cid] || {};
      (Array.isArray(c.items) ? c.items : []).forEach((it) => {
        const payload = String((it && it.payload) || '');
        const note = String((it && it.note) || '');
        if (q && !payload.toLowerCase().includes(q) && !note.toLowerCase().includes(q)) return;
        items.push({ payload, note });
      });
    });
    if (!items.length) {
      host.innerHTML = `<p class="empty-note">${q ? `Tidak ada payload yang cocok dengan "${esc(q)}".` : 'Tidak ada payload pada kategori ini.'}</p>`;
      return;
    }
    const cap = 400;
    const shown = items.slice(0, cap);
    let html = '';
    if (items.length > shown.length) {
      html += `<p class="field-hint">Menampilkan ${shown.length} dari ${items.length} payload. Persempit dengan kategori atau kata kunci.</p>`;
    }
    html += shown.map((it) => `<div class="payload-item">
        <code class="payload-item__code">${esc(it.payload)}</code>
        ${it.note ? `<span class="payload-item__note">${esc(it.note)}</span>` : ''}
        <button type="button" class="btn btn--ghost btn--xs" data-act="copy" data-copy="${esc(it.payload)}">Salin</button>
      </div>`).join('');
    host.innerHTML = html;
  }

  function renderRepeaterResult(r, reqMethod) {
    const host = $('#rp-result');
    if (!host) return;
    const res = r || {};
    const status = intOr(res.status, 0);
    const codeCls = status >= 500 ? 'is-err' : (status >= 400 ? 'is-bad' : '');
    const metaBits = [];
    if (res.reason) metaBits.push(res.reason);
    if (res.http_version) metaBits.push(res.http_version);
    metaBits.push(`${Number(res.elapsed_ms || 0).toFixed(1)} ms`);
    metaBits.push(fmtBytes(res.size || 0));
    if (res.truncated) metaBits.push('body dipotong');
    metaBits.push(`${reqMethod || ''} ${res.url || ''}`.trim());
    let headersText = '';
    if (Array.isArray(res.headers_list) && res.headers_list.length) {
      headersText = res.headers_list.map((pair) => {
        if (Array.isArray(pair)) return `${pair[0]}: ${pair[1]}`;
        return String(pair);
      }).join('\n');
    } else if (res.headers && typeof res.headers === 'object') {
      headersText = Object.keys(res.headers).map((k) => `${k}: ${res.headers[k]}`).join('\n');
    }
    const body = typeof res.body === 'string' ? res.body : '';
    host.className = 'rp-result';
    host.innerHTML = `<div class="rp-status">
        <span class="rp-status__code ${codeCls}">${status}</span>
        <span class="rp-status__meta">${esc(metaBits.join(' · '))}</span>
      </div>
      <div class="rp-section-title">Header respons</div>
      <pre class="raw-headers">${esc(headersText || '(tidak ada header)')}</pre>
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px">
        <div class="rp-section-title">Body</div>
        <button type="button" class="kv-copy" data-act="copy" data-copy="${esc(body)}">Salin body</button>
      </div>
      <pre class="pre-raw">${esc(body || '(body kosong)')}</pre>`;
  }

  async function onRepeaterSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = $('#rp-send-btn') || form.querySelector('button[type="submit"]');
    const url = (((($('#rp-url') || {}).value) || '')).trim();
    const method = (($('#rp-method') || {}).value) || 'GET';
    const headersRaw = (($('#rp-headers') || {}).value) || '';
    const bodyRaw = (($('#rp-body') || {}).value) || '';
    const follow = Boolean((($('#rp-follow') || {}).checked));
    const timeoutRaw = Number((($('#rp-timeout') || {}).value));
    const timeout = Number.isFinite(timeoutRaw) ? Math.min(30, Math.max(1, timeoutRaw)) : 15;
    if (!/^https?:\/\//i.test(url)) {
      toast('URL harus diawali http:// atau https://.', 'warn');
      const el = $('#rp-url');
      if (el) el.focus();
      return;
    }
    const body = { method, url, headers: headersRaw, follow_redirects: follow, timeout };
    if (bodyRaw.trim() !== '') body.body = bodyRaw;
    await withBusy(btn, async () => {
      try {
        const res = await api('/api/utils/repeater', { method: 'POST', body });
        renderRepeaterResult(res, method);
      } catch (err) {
        toast(err.message || 'Request repeater gagal.', 'error', 7000);
      }
    }, 'Mengirim…');
  }

  function renderLoginTestResult(r) {
    const host = $('#lt-result');
    if (!host) return;
    const res = r || {};
    host.className = 'lt-result';
    let html = '';
    if (res.error) {
      html += `<div class="jwt-banner jwt-banner--bad">${esc(res.error)}</div>`;
    }
    if (res.found && res.success) {
      const s = res.success || {};
      const bits = [];
      if (s.status !== undefined && s.status !== null) bits.push(`HTTP ${s.status}`);
      if (s.final_url) bits.push(`→ ${s.final_url}`);
      if (s.reason) bits.push(`alasan: ${s.reason}`);
      if (s.after_attempts !== undefined && s.after_attempts !== null) bits.push(`percobaan ke-${s.after_attempts}`);
      html += `<div class="lt-found"><strong>${esc(s.username || '—')} / ${esc(s.password || '—')}</strong>
        <div class="field-hint" style="margin-top:4px">${esc(bits.join(' · ') || 'Kredensial cocok.')}</div></div>`;
    } else if (!res.error) {
      html += `<div class="jwt-banner">Tidak ditemukan kombinasi kredensial yang berhasil${res.form_found === false ? ' (form login tidak terdeteksi)' : ''}.</div>`;
    }
    const rlAfter = res.rate_limited_after !== null && res.rate_limited_after !== undefined ? ` (setelah ${res.rate_limited_after})` : '';
    const meta = [
      { label: 'URL', value: res.url, mono: true },
      { label: 'Action', value: res.action, mono: true },
      { label: 'Method', value: res.method },
      { label: 'Field username', value: res.username_field, mono: true },
      { label: 'Field password', value: res.password_field, mono: true },
      { label: 'Form ditemukan', value: res.form_found ? 'ya' : 'tidak' },
      { label: 'Attempts / tested', value: `${intOr(res.attempts, 0)} / ${intOr(res.tested, 0)}` },
      { label: 'Baseline status', value: res.baseline_status === null || res.baseline_status === undefined ? '—' : String(res.baseline_status) },
      { label: 'Rate limited', value: res.rate_limited ? `ya${rlAfter}` : 'tidak' },
    ];
    html += kvCells(meta);
    const notes = Array.isArray(res.notes) ? res.notes.filter((n) => String(n || '').trim()) : [];
    if (notes.length) html += `<ul class="lt-notes">${notes.map((n) => `<li>${esc(n)}</li>`).join('')}</ul>`;
    host.innerHTML = html;
  }

  async function onLoginTestSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = $('#lt-submit') || form.querySelector('button[type="submit"]');
    const url = (((($('#lt-url') || {}).value) || '')).trim();
    if (!/^https?:\/\//i.test(url)) {
      toast('URL login harus diawali http:// atau https://.', 'warn');
      const el = $('#lt-url');
      if (el) el.focus();
      return;
    }
    const maxRaw = intOr((($('#lt-maxattempts') || {}).value), 24);
    const maxAttempts = Math.min(200, Math.max(1, maxRaw));
    const payload = {
      url,
      method: (($('#lt-method') || {}).value) || 'POST',
      usernames: (($('#lt-usernames') || {}).value) || '',
      passwords: (($('#lt-passwords') || {}).value) || '',
      username_wordlist: (($('#lt-userwl') || {}).value) || '',
      password_wordlist: (($('#lt-passwl') || {}).value) || '',
      username_field: (((($('#lt-ufield') || {}).value) || '')).trim(),
      password_field: (((($('#lt-pfield') || {}).value) || '')).trim(),
      success_regex: (((($('#lt-success') || {}).value) || '')).trim(),
      failure_regex: (((($('#lt-failure') || {}).value) || '')).trim(),
      max_attempts: maxAttempts,
      detect_rate_limit: Boolean((($('#lt-ratelimit') || {}).checked)),
      stop_on_lockout: Boolean((($('#lt-stoplock') || {}).checked)),
    };
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/utils/login-test', { method: 'POST', body: payload });
        renderLoginTestResult(data.result || null);
      } catch (err) {
        toast(err.message || 'Uji login gagal.', 'error', 7000);
      }
    }, 'Menguji…');
  }

  // ------------------------------------------------------------------------
  // Pengaturan: scan, OOB, integrasi
  // ------------------------------------------------------------------------
  const SETTINGS_NAMES = ['scan', 'oob', 'integrations', 'security'];

  const SCAN_FIELD_GROUPS = [
    {
      title: 'Koneksi & laju',
      cols: 3,
      fields: [
        { key: 'concurrency', label: 'Concurrency', kind: 'int', min: 1, max: 50, hint: '1–50 koneksi paralel' },
        { key: 'timeout', label: 'Timeout request (dtk)', kind: 'float', min: 1, max: 120, step: 1 },
        { key: 'retries', label: 'Retries', kind: 'int', min: 0, max: 5 },
        { key: 'delay', label: 'Delay antar-request (dtk)', kind: 'float', min: 0, max: 10, step: 0.1 },
        { key: 'jitter', label: 'Jitter (dtk)', kind: 'float', min: 0, max: 5, step: 0.1 },
      ],
    },
    {
      title: 'Batas pemindaian',
      cols: 2,
      fields: [
        { key: 'max_requests', label: 'Maks. request per scan', kind: 'int', min: 10, max: 50000 },
        { key: 'max_pages', label: 'Maks. halaman crawl', kind: 'int', min: 1, max: 500 },
        { key: 'max_depth', label: 'Kedalaman crawl', kind: 'int', min: 0, max: 6 },
        { key: 'max_template_requests', label: 'Maks. request template', kind: 'int', min: 1, max: 5000 },
      ],
    },
    {
      title: 'Port, wordlist & TLS',
      cols: 3,
      fields: [
        { key: 'ports', label: 'Port', kind: 'text', maxlength: 160, hint: 'mis. top1000, top100, 80,443,8000-8010' },
        { key: 'port_concurrency', label: 'Concurrency port', kind: 'int', min: 1, max: 1000 },
        { key: 'port_timeout', label: 'Timeout port (dtk)', kind: 'float', min: 0.2, max: 10, step: 0.1 },
        { key: 'wordlist_limit', label: 'Batas baris wordlist', kind: 'int', min: 1, max: 5000 },
        { key: 'verify_tls', label: 'Verifikasi TLS', kind: 'check', hint: 'Nonaktifkan hanya untuk target lab bersertifikat self-signed.' },
        { key: 'allow_intrusive_templates', label: 'Izinkan template intrusive', kind: 'check', hint: 'Template bertanda intrusive hanya berjalan bila diizinkan.' },
      ],
    },
    {
      title: 'Identitas & proxy',
      cols: 2,
      fields: [
        { key: 'user_agent', label: 'User-Agent', kind: 'text', wide: true, maxlength: 300 },
        { key: 'proxy', label: 'Proxy', kind: 'proxy', wide: true, hint: 'Format http(s):// atau socks5(h)://. Nilai bertopeng (***) tidak menimpa proxy tersimpan; kosongkan field untuk menghapus proxy.' },
      ],
    },
  ];

  function scanFieldLabel(key) {
    for (const g of SCAN_FIELD_GROUPS) {
      for (const f of g.fields) if (f.key === key) return f.label;
    }
    return key;
  }

  function scanFieldHtml(f) {
    const val = f.value === null || f.value === undefined ? '' : f.value;
    const id = `scan-${f.key}`;
    const wide = f.wide ? ' style="grid-column:1 / -1"' : '';
    if (f.kind === 'check') {
      return `<div class="field field--checkcol settings-check"${wide}>
        <label class="check" for="${esc(id)}"><input id="${esc(id)}" type="checkbox" data-scan-key="${esc(f.key)}" data-scan-kind="check" ${val ? 'checked' : ''}> <span>${esc(f.label)}</span></label>
        ${f.hint ? `<p class="field-hint">${esc(f.hint)}</p>` : ''}
      </div>`;
    }
    const attrs = [];
    if (f.kind === 'int') {
      attrs.push('type="number"', 'step="1"');
      if (f.min !== undefined) attrs.push(`min="${f.min}"`);
      if (f.max !== undefined) attrs.push(`max="${f.max}"`);
    } else if (f.kind === 'float') {
      attrs.push('type="number"', `step="${f.step || 0.1}"`);
      if (f.min !== undefined) attrs.push(`min="${f.min}"`);
      if (f.max !== undefined) attrs.push(`max="${f.max}"`);
    } else {
      attrs.push('type="text"', 'spellcheck="false"');
    }
    if (f.maxlength) attrs.push(`maxlength="${f.maxlength}"`);
    attrs.push('autocomplete="off"');
    const input = `<input id="${esc(id)}" data-scan-key="${esc(f.key)}" data-scan-kind="${esc(f.kind)}" value="${esc(val)}" ${attrs.join(' ')}>`;
    return `<div class="field"${wide}><label for="${esc(id)}">${esc(f.label)}</label>${input}${f.hint ? `<p class="field-hint">${esc(f.hint)}</p>` : ''}</div>`;
  }

  function renderScanSettingsFields() {
    const host = $('#settings-scan-fields');
    if (!host) return;
    const scan = (S.settings && S.settings.scan) || (S.boot && S.boot.scan_defaults) || {};
    host.innerHTML = SCAN_FIELD_GROUPS.map((g) => {
      const fields = g.fields.map((f) => scanFieldHtml(Object.assign({}, f, { value: scan[f.key] }))).join('');
      return `<section class="settings-group">
        <h3 class="settings-group__title">${esc(g.title)}</h3>
        <div class="settings-grid ${g.cols === 3 ? 'settings-grid--3' : ''}">${fields}</div>
      </section>`;
    }).join('');
  }

  function collectScanSettings() {
    const values = {};
    $$('#settings-scan-fields [data-scan-key]').forEach((el) => {
      const key = el.dataset.scanKey;
      const kind = el.dataset.scanKind || 'text';
      if (kind === 'check') { values[key] = Boolean(el.checked); return; }
      const raw = String(el.value === undefined || el.value === null ? '' : el.value).trim();
      if (kind === 'proxy') {
        if (raw.includes('***')) return; // nilai bertopeng = tidak diubah
        values[key] = raw; // kosong = hapus proxy
        return;
      }
      if (raw === '') return;
      if (kind === 'int') {
        const n = Number(raw);
        if (!Number.isFinite(n) || !Number.isInteger(n)) throw new Error(`${scanFieldLabel(key)} harus berupa bilangan bulat.`);
        values[key] = n;
      } else if (kind === 'float') {
        const n = Number(raw);
        if (!Number.isFinite(n)) throw new Error(`${scanFieldLabel(key)} harus berupa angka.`);
        values[key] = n;
      } else {
        values[key] = raw;
      }
    });
    return values;
  }

  function renderIntegrationsFields() {
    const host = $('#settings-integrations-fields');
    if (!host) return;
    const integ = (S.settings && S.settings.integrations) || {};
    const keys = Object.keys(integ);
    if (!keys.length) {
      host.innerHTML = '<p class="empty-note">Tidak ada integrasi terdaftar.</p>';
      return;
    }
    const fields = keys.map((key) => {
      const it = integ[key] || {};
      const configured = Boolean(it.configured);
      const value = configured ? (it.masked || '') : '';
      const id = `integ-${key}`;
      const hint = configured
        ? `Tersimpan (${it.masked || 'terisi'}) · biarkan nilai bertopeng untuk mempertahankan; kosongkan field untuk menghapus.`
        : 'Belum diatur · kosongkan untuk membiarkan tetap kosong.';
      return `<div class="field">
        <label for="${esc(id)}">${esc(it.label || key)}</label>
        <input id="${esc(id)}" type="text" data-integration-key="${esc(key)}" value="${esc(value)}" autocomplete="off" spellcheck="false" placeholder="${configured ? 'Nilai tersimpan (bertopeng)' : 'Belum diatur'}">
        <p class="field-hint">${esc(hint)}</p>
      </div>`;
    }).join('');
    host.innerHTML = `<div class="settings-grid">${fields}</div>`;
  }

  function applySettings() {
    const st = S.settings;
    if (!st) return;
    renderScanSettingsFields();
    const oob = st.oob || {};
    const setVal = (sel, v) => {
      const el = $(sel);
      if (el && v !== undefined && v !== null) el.value = String(v);
    };
    setVal('#oob-provider', oob.provider || 'interactsh_public');
    setVal('#oob-ttl', oob.session_ttl_hours !== undefined && oob.session_ttl_hours !== null ? oob.session_ttl_hours : 24);
    setVal('#oob-server', oob.server || '');
    setVal('#oob-self', oob.self_hosted_url || '');
    setVal('#oob-callback', oob.callback_base_url || '');
    renderIntegrationsFields();
  }

  async function loadSettings(force = false) {
    if (S.settings && S.settingsLoaded && !force) { applySettings(); return; }
    const data = await api('/api/settings');
    S.settings = data;
    S.settingsLoaded = true;
    applySettings();
  }

  function selectSettings(name, scroll = true) {
    const target = SETTINGS_NAMES.includes(name) ? name : 'scan';
    const nav = $('#settings-subnav');
    if (nav) $$('.subnav__btn[data-settings]', nav).forEach((b) => b.classList.toggle('is-active', b.dataset.settings === target));
    $$('.settings-pane[data-settings-pane]').forEach((p) => { p.hidden = p.dataset.settingsPane !== target; });
    if (scroll && nav && typeof nav.scrollIntoView === 'function') nav.scrollIntoView({ behavior: 'smooth', block: 'start' });
    if (target === 'security') loadSecurity().catch((err) => toast(err.message || 'Gagal memuat data keamanan.', 'error'));
  }

  async function onScanSettingsSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    let values;
    try {
      values = collectScanSettings();
    } catch (err) {
      toast(err.message || 'Nilai pengaturan tidak valid.', 'warn', 5200);
      return;
    }
    if (!Object.keys(values).length) {
      toast('Tidak ada perubahan pengaturan untuk disimpan.', 'info');
      return;
    }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/settings/scan', { method: 'PUT', body: { values } });
        if (data.settings && typeof data.settings === 'object') S.settings = data.settings;
        else if (S.settings) S.settings.scan = data.scan || S.settings.scan;
        if (data.scan && S.settings) S.settings.scan = data.scan;
        if (S.boot && S.settings && S.settings.scan) {
          S.boot.scan_defaults = Object.assign({}, S.boot.scan_defaults || {}, S.settings.scan);
          applyScanDefaults();
        }
        applySettings();
        const saved = Array.isArray(data.saved) ? data.saved.length : Object.keys(values).length;
        toast(`Pengaturan scan disimpan (${saved} opsi).`, 'ok');
      } catch (err) {
        toast(err.message || 'Gagal menyimpan pengaturan scan.', 'error', 6500);
      }
    }, 'Menyimpan…');
  }

  async function onOobSettingsSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const values = {
      provider: (($('#oob-provider') || {}).value) || 'interactsh_public',
      server: (((($('#oob-server') || {}).value) || '')).trim(),
      self_hosted_url: (((($('#oob-self') || {}).value) || '')).trim(),
      callback_base_url: (((($('#oob-callback') || {}).value) || '')).trim(),
    };
    const ttlRaw = (((($('#oob-ttl') || {}).value) || '')).trim();
    if (ttlRaw !== '') {
      const ttl = Number(ttlRaw);
      if (!Number.isFinite(ttl) || ttl < 1 || ttl > 168) {
        toast('TTL sesi OOB harus di antara 1 dan 168 jam.', 'warn');
        return;
      }
      values.session_ttl_hours = ttl;
    }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/settings/oob', { method: 'PUT', body: { values } });
        if (S.settings) S.settings.oob = data.oob || S.settings.oob;
        if (S.boot) S.boot.oob = data.oob || S.boot.oob;
        applySettings();
        toast('Pengaturan OOB disimpan.', 'ok');
      } catch (err) {
        toast(err.message || 'Gagal menyimpan pengaturan OOB.', 'error', 6500);
      }
    }, 'Menyimpan…');
  }

  async function onIntegrationsSubmit(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const values = {};
    $$('#settings-integrations-fields [data-integration-key]').forEach((el) => {
      values[el.dataset.integrationKey] = String(el.value || '').trim();
    });
    if (!Object.keys(values).length) {
      toast('Tidak ada integrasi untuk disimpan.', 'warn');
      return;
    }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/settings/integrations', { method: 'PUT', body: { values } });
        if (S.settings) S.settings.integrations = data.integrations || (S.settings.integrations || {});
        renderIntegrationsFields();
        toast('Integrasi disimpan (nilai terenkripsi).', 'ok');
      } catch (err) {
        toast(err.message || 'Gagal menyimpan integrasi.', 'error', 6500);
      }
    }, 'Menyimpan…');
  }

  // ------------------------------------------------------------------------
  // Keamanan akun: sesi, username/password, 2FA
  // ------------------------------------------------------------------------
  function userAgentBrief(ua) {
    const s = String(ua || '').trim();
    if (!s) return 'Perangkat tidak diketahui';
    let browser = '';
    if (/Edg\//.test(s)) browser = 'Edge';
    else if (/OPR\//.test(s)) browser = 'Opera';
    else if (/Chrome\//.test(s)) browser = 'Chrome';
    else if (/Firefox\//.test(s)) browser = 'Firefox';
    else if (/Safari\//.test(s)) browser = 'Safari';
    let os = '';
    if (/Android/.test(s)) os = 'Android';
    else if (/iPhone|iPad|iOS/.test(s)) os = 'iOS';
    else if (/Windows/.test(s)) os = 'Windows';
    else if (/Mac OS X|Macintosh/.test(s)) os = 'macOS';
    else if (/Linux/.test(s)) os = 'Linux';
    const bits = [browser, os].filter(Boolean);
    return bits.length ? bits.join(' · ') : s.slice(0, 60);
  }

  function renderSessions() {
    const host = $('#sessions-list');
    if (!host) return;
    const items = S.security.sessions || [];
    if (!items.length) {
      host.innerHTML = '<p class="empty-note">Tidak ada sesi login yang tercatat.</p>';
      return;
    }
    const rows = items.map((s) => {
      const id = intOr(s.id, 0);
      const active = Boolean(s.active);
      const current = Boolean(s.current);
      const revoked = Boolean(s.revoked);
      let status = '<span class="status-tag status-tag--off">KEDALUWARSA</span>';
      if (active) status = '<span class="status-tag status-tag--on">AKTIF</span>';
      else if (revoked) status = '<span class="status-tag status-tag--off">DICABUT</span>';
      const uaBrief = esc(userAgentBrief(s.user_agent));
      const uaFull = esc(String(s.user_agent || ''));
      return `<tr class="${current ? 'session-row-current' : ''}">
        <td class="cell-mono">#${id}</td>
        <td><span class="cell-strong">${uaBrief}</span>${s.user_agent ? `<span class="cell-sub" title="${uaFull}">${uaFull}</span>` : ''}</td>
        <td class="cell-mono">${esc(s.ip || '—')}</td>
        <td class="cell-dim nowrap">${esc(fmtWhen(s.created_at))}</td>
        <td class="cell-dim nowrap">${esc(fmtWhen(s.expires_at))}</td>
        <td>${status}${s.full_shell ? ' <span class="status-tag status-tag--warn">FULL SHELL</span>' : ''}${current ? ' <span class="pill pill--profile">SESI INI</span>' : ''}</td>
        <td class="cell-actions">${active && !current ? `<button type="button" class="btn btn--danger-ghost btn--xs" data-act="sess-revoke" data-id="${id}">Cabut</button>` : ''}</td>
      </tr>`;
    }).join('');
    host.innerHTML = `<table class="data-table">
      <thead><tr><th>ID</th><th>Perangkat</th><th>IP</th><th>Masuk</th><th>Kedaluwarsa</th><th>Status</th><th></th></tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
  }

  function renderTwofaBox() {
    const host = $('#twofa-box');
    const statusEl = $('#twofa-status');
    if (!host) return;
    const enabled = Boolean(S.boot && S.boot.user && S.boot.user.totp_enabled);
    if (statusEl) {
      statusEl.textContent = enabled ? 'AKTIF' : 'NONAKTIF';
      statusEl.className = `status-tag ${enabled ? 'status-tag--on' : 'status-tag--off'}`;
    }
    const codes = Array.isArray(S.twofa.codes) ? S.twofa.codes : null;
    if (enabled) {
      const codesHtml = codes && codes.length
        ? `<div class="twofa-box">
            <strong>Simpan recovery code berikut sekarang</strong>
            <p class="field-hint">Kode hanya ditampilkan sekali. Setiap kode dapat dipakai satu kali bila perangkat authenticator hilang.</p>
            <div class="recovery-codes">${codes.map((c) => `<span>${esc(c)}</span>`).join('')}</div>
            <div><button type="button" class="btn btn--ghost btn--xs" data-act="copy" data-copy="${esc(codes.join('\n'))}">Salin semua kode</button></div>
          </div>`
        : '';
      host.innerHTML = `<div class="twofa-panel">
        ${codesHtml}
        <p class="field-hint">2FA aktif. Login baru memerlukan kode 6 digit dari aplikasi authenticator (TOTP) atau recovery code.</p>
        <div class="form-actions">
          <button type="button" class="btn btn--secondary btn--sm" data-twofa="regen">Buat ulang recovery code</button>
          <button type="button" class="btn btn--danger-ghost btn--sm" data-twofa="disable">Nonaktifkan 2FA</button>
        </div>
      </div>`;
      return;
    }
    if (S.twofa.secret) {
      const secret = S.twofa.secret;
      const uri = S.twofa.uri || '';
      host.innerHTML = `<div class="twofa-panel">
        <div class="twofa-box">
          <strong>1. Tambahkan secret ke aplikasi authenticator</strong>
          <p class="field-hint">Masukkan secret berikut secara manual (time-based, 6 digit, 30 detik) atau impor URI di bawah.</p>
          <code class="twofa-secret">${esc(secret)}</code>
          <div class="form-actions">
            <button type="button" class="btn btn--ghost btn--xs" data-act="copy" data-copy="${esc(secret)}">Salin secret</button>
            ${uri ? `<button type="button" class="btn btn--ghost btn--xs" data-act="copy" data-copy="${esc(uri)}">Salin URI otpauth</button>` : ''}
          </div>
          ${uri ? `<div class="twofa-uri">${esc(uri)}</div>` : ''}
        </div>
        <div class="twofa-box">
          <strong>2. Verifikasi kode 6 digit</strong>
          <div class="field">
            <label for="twofa-code">Kode dari aplikasi authenticator</label>
            <input id="twofa-code" type="text" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="123456" spellcheck="false">
          </div>
          <div class="form-actions">
            <button type="button" class="btn btn--primary btn--sm" data-twofa="confirm">Aktifkan 2FA</button>
            <button type="button" class="btn btn--ghost btn--sm" data-twofa="cancel">Batal</button>
          </div>
        </div>
      </div>`;
      return;
    }
    host.innerHTML = `<div class="twofa-panel">
      <p class="field-hint">2FA belum aktif. Setelah diaktifkan, login memerlukan kode 6 digit dari aplikasi authenticator (TOTP) dan recovery code cadangan.</p>
      <div><button type="button" class="btn btn--primary btn--sm" data-twofa="setup">Mulai setup 2FA</button></div>
    </div>`;
  }

  async function loadSecurity() {
    const data = await api('/api/auth/sessions');
    S.security.sessions = Array.isArray(data.sessions) ? data.sessions : [];
    renderSessions();
    renderTwofaBox();
  }

  async function revokeSession(id) {
    const sid = intOr(id, 0);
    const ok = await openConfirm({
      title: 'Cabut sesi login',
      message: `Cabut sesi #${sid}? Perangkat tersebut akan langsung keluar dan terminal web-nya ditutup.`,
      okLabel: 'Cabut sesi',
    });
    if (!ok) return;
    try {
      const data = await api(`/api/auth/sessions/${sid}/revoke`, { method: 'POST', body: {} });
      toast(`Sesi #${sid} dicabut${data.closed_terminals ? ` · ${intOr(data.closed_terminals, 0)} terminal ditutup` : ''}.`, 'ok', 4800);
      await loadSecurity();
    } catch (err) {
      toast(err.message || 'Gagal mencabut sesi.', 'error', 6000);
    }
  }

  async function revokeOtherSessions(btn) {
    const ok = await openConfirm({
      title: 'Cabut semua sesi lain',
      message: 'Semua perangkat lain yang masih login akan dikeluarkan dan terminalnya ditutup. Sesi yang sedang dipakai tetap aktif.',
      okLabel: 'Cabut sesi lain',
    });
    if (!ok) return;
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/auth/sessions/revoke-others', { method: 'POST', body: {} });
        const revoked = intOr(data.revoked, 0);
        const closed = intOr(data.closed_terminals, 0);
        toast(`${revoked} sesi lain dicabut${closed ? ` · ${closed} terminal ditutup` : ''}.`, 'ok', 5200);
        await loadSecurity();
      } catch (err) {
        toast(err.message || 'Gagal mencabut sesi lain.', 'error', 6200);
      }
    }, 'Mencabut…');
  }

  async function onChangeUsername(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const unameEl = $('#cu-username');
    const pwEl = $('#cu-password');
    const username = (((unameEl && unameEl.value) || '')).trim();
    const password = (pwEl && pwEl.value) || '';
    if (!username) { toast('Username baru wajib diisi.', 'warn'); if (unameEl) unameEl.focus(); return; }
    if (!password) { toast('Password saat ini wajib diisi untuk mengubah username.', 'warn'); if (pwEl) pwEl.focus(); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/auth/username', { method: 'POST', body: { username, password } });
        if (!S.boot) S.boot = {};
        if (!S.boot.user) S.boot.user = {};
        S.boot.user.username = data.username || username;
        if (pwEl) pwEl.value = '';
        if (unameEl) unameEl.value = S.boot.user.username;
        applyUserUI();
        toast(`Username diubah menjadi "${S.boot.user.username}".`, 'ok');
      } catch (err) {
        toast(err.message || 'Gagal mengubah username.', 'error', 6200);
      }
    }, 'Menyimpan…');
  }

  async function onChangePassword(ev) {
    ev.preventDefault();
    const form = ev.currentTarget;
    const btn = form.querySelector('button[type="submit"]');
    const curEl = $('#cp-current');
    const newEl = $('#cp-new');
    const confEl = $('#cp-confirm');
    const current = (curEl && curEl.value) || '';
    const next = (newEl && newEl.value) || '';
    const confirm = (confEl && confEl.value) || '';
    const minLen = Number((S.boot && S.boot.password_min_length) || 12);
    if (!current) { toast('Password saat ini wajib diisi.', 'warn'); if (curEl) curEl.focus(); return; }
    if (next.length < minLen) { toast(`Password baru minimal ${minLen} karakter.`, 'warn'); if (newEl) newEl.focus(); return; }
    if (next !== confirm) { toast('Ulangi password baru tidak sama.', 'warn'); if (confEl) confEl.focus(); return; }
    await withBusy(btn, async () => {
      try {
        const data = await api('/api/auth/change-password', { method: 'POST', body: { current_password: current, new_password: next } });
        [curEl, newEl, confEl].forEach((el) => { if (el) el.value = ''; });
        const extra = data.sessions_revoked ? ' Sesi lain telah dicabut.' : '';
        toast(`Password diubah.${extra}`, 'ok', 5600);
        loadSecurity().catch(() => {});
      } catch (err) {
        toast(err.message || 'Gagal mengubah password.', 'error', 6500);
      }
    }, 'Menyimpan…');
  }

  async function onTwofaAction(action, btn) {
    if (action === 'setup') {
      await withBusy(btn, async () => {
        try {
          const data = await api('/api/auth/2fa/setup', { method: 'POST', body: {} });
          S.twofa.secret = data.secret || '';
          S.twofa.uri = data.otpauth_uri || '';
          S.twofa.codes = null;
          renderTwofaBox();
        } catch (err) {
          toast(err.message || 'Gagal memulai setup 2FA.', 'error', 6200);
        }
      }, 'Menyiapkan…');
      return;
    }
    if (action === 'cancel') {
      S.twofa.secret = null;
      S.twofa.uri = null;
      S.twofa.codes = null;
      renderTwofaBox();
      return;
    }
    if (action === 'confirm') {
      const input = $('#twofa-code');
      const code = String((input && input.value) || '').replace(/\s+/g, '');
      if (!/^\d{6}$/.test(code)) {
        toast('Masukkan kode 6 digit dari aplikasi authenticator.', 'warn');
        if (input) input.focus();
        return;
      }
      await withBusy(btn, async () => {
        try {
          const data = await api('/api/auth/2fa/confirm', { method: 'POST', body: { code } });
          if (S.boot && S.boot.user) S.boot.user.totp_enabled = true;
          S.twofa.secret = null;
          S.twofa.uri = null;
          S.twofa.codes = Array.isArray(data.recovery_codes) ? data.recovery_codes : [];
          applyUserUI();
          renderTwofaBox();
          toast('2FA aktif. Simpan recovery code di tempat aman.', 'ok', 6000);
          loadSecurity().catch(() => {});
        } catch (err) {
          toast(err.message || 'Kode 2FA tidak valid.', 'error', 6200);
        }
      }, 'Memverifikasi…');
      return;
    }
    if (action === 'regen') {
      const pw = await openPrompt({
        title: 'Buat ulang recovery code',
        message: 'Masukkan password akun. Semua recovery code lama tidak berlaku lagi setelah kode baru dibuat.',
        label: 'Password saat ini',
        type: 'password',
        okLabel: 'Buat ulang',
        placeholder: 'Password saat ini',
      });
      if (pw === null) return;
      if (!pw) { toast('Password wajib diisi.', 'warn'); return; }
      await withBusy(btn, async () => {
        try {
          const data = await api('/api/auth/2fa/recovery-codes', { method: 'POST', body: { password: pw } });
          S.twofa.codes = Array.isArray(data.recovery_codes) ? data.recovery_codes : [];
          renderTwofaBox();
          toast('Recovery code baru dibuat. Salin sekarang — hanya tampil sekali.', 'ok', 6200);
        } catch (err) {
          toast(err.message || 'Gagal membuat ulang recovery code.', 'error', 6200);
        }
      }, 'Memproses…');
      return;
    }
    if (action === 'disable') {
      const pw = await openPrompt({
        title: 'Nonaktifkan 2FA',
        message: '2FA akan dinonaktifkan dan semua recovery code lama tidak berlaku. Masukkan password akun untuk melanjutkan.',
        label: 'Password saat ini',
        type: 'password',
        okLabel: 'Nonaktifkan 2FA',
        danger: true,
        placeholder: 'Password saat ini',
      });
      if (pw === null) return;
      if (!pw) { toast('Password wajib diisi.', 'warn'); return; }
      await withBusy(btn, async () => {
        try {
          await api('/api/auth/2fa/disable', { method: 'POST', body: { password: pw } });
          if (S.boot && S.boot.user) S.boot.user.totp_enabled = false;
          S.twofa.secret = null;
          S.twofa.uri = null;
          S.twofa.codes = null;
          applyUserUI();
          renderTwofaBox();
          toast('2FA dinonaktifkan.', 'ok', 4800);
          loadSecurity().catch(() => {});
        } catch (err) {
          toast(err.message || 'Gagal menonaktifkan 2FA.', 'error', 6200);
        }
      }, 'Memproses…');
    }
  }

  // ------------------------------------------------------------------------
  // Terminal web (xterm.js + WebSocket /ws/terminal)
  // ------------------------------------------------------------------------
  function termSetStatus(text) {
    const el = $('#term-status');
    if (el) el.textContent = text || '';
  }

  function termVeil(show, title, sub) {
    const veil = $('#term-veil');
    if (!veil) return;
    veil.hidden = !show;
    if (show) {
      const t = $('#term-veil-title');
      const s = $('#term-veil-sub');
      if (t && title !== undefined) t.textContent = title;
      if (s && sub !== undefined) s.textContent = sub;
    }
  }

  function syncTermBootFlags() {
    const on = S.terminal.mode === 'full';
    if (!S.boot) return;
    if (S.boot.session && typeof S.boot.session === 'object') S.boot.session.full_shell = on;
    if (S.boot.terminal && typeof S.boot.terminal === 'object') S.boot.terminal.full_shell = on;
  }

  function applyTermModeUI() {
    const mode = S.terminal.mode === 'full' ? 'full' : 'safe';
    const fullAvail = Boolean(S.boot && S.boot.terminal && S.boot.terminal.full);
    const tag = $('#term-mode-tag');
    if (tag) {
      tag.textContent = mode === 'full' ? 'FULL SHELL' : 'SAFE CONSOLE';
      tag.className = mode === 'full' ? 'mode-tag mode-tag--full' : (fullAvail ? 'mode-tag' : 'mode-tag mode-tag--off');
    }
    const btn = $('#term-mode-btn');
    if (btn) {
      if (mode === 'full') {
        btn.textContent = 'Kembali ke Safe Console';
        btn.disabled = false;
      } else if (!fullAvail) {
        btn.textContent = 'Full Shell tidak tersedia';
        btn.disabled = true;
      } else {
        btn.textContent = 'Aktifkan Full Shell';
        btn.disabled = false;
      }
    }
    const foot = $('#term-foot-mode');
    if (foot) {
      foot.innerHTML = mode === 'full'
        ? 'Full Shell POSIX — perintah berjalan sebagai proses login pengguna server.'
        : 'Safe Console — hanya perintah <code>goodseye</code> (tanpa <code>web</code>).';
    }
  }

  function termSend(obj) {
    const ws = S.terminal.ws;
    if (!ws || ws.readyState !== 1) return false;
    try {
      ws.send(JSON.stringify(obj));
      return true;
    } catch (_e) {
      return false;
    }
  }

  function termStopPing() {
    if (S.terminal.pingTimer) {
      clearInterval(S.terminal.pingTimer);
      S.terminal.pingTimer = null;
    }
  }

  function termFit() {
    const t = S.terminal;
    if (!t.created || !t.term) return;
    const panel = $('#tab-terminal');
    if (!panel || !panel.classList.contains('is-active')) return;
    try {
      if (t.fit && typeof t.fit.fit === 'function') t.fit.fit();
    } catch (_e) {
      return;
    }
    const ws = t.ws;
    if (ws && ws.readyState === 1 && t.term.cols && t.term.rows) {
      try {
        ws.send(JSON.stringify({ type: 'resize', cols: t.term.cols, rows: t.term.rows }));
      } catch (_e) { /* resize opsional */ }
    }
  }

  function termScheduleFit() {
    const t = S.terminal;
    if (!t.created) return;
    if (t.resizeTimer) clearTimeout(t.resizeTimer);
    t.resizeTimer = setTimeout(() => {
      t.resizeTimer = null;
      termFit();
    }, 120);
  }

  function initTerminal() {
    const t = S.terminal;
    if (t.created) return true;
    const host = $('#terminal');
    if (!host) return false;
    if (typeof window.Terminal !== 'function') {
      termVeil(true, 'Terminal tidak tersedia', 'Berkas xterm.js gagal dimuat. Muat ulang halaman untuk mencoba lagi.');
      return false;
    }
    let term;
    try {
      term = new window.Terminal({
        cursorBlink: true,
        cursorStyle: 'bar',
        fontSize: 13,
        lineHeight: 1.2,
        fontFamily: '"Cascadia Mono", Consolas, "Courier New", monospace',
        scrollback: 2500,
        allowProposedApi: true,
        theme: {
          background: '#041015',
          foreground: '#efe7d3',
          cursor: '#e3a455',
          cursorAccent: '#041015',
          selectionBackground: 'rgba(98, 210, 195, 0.28)',
          black: '#0b1f26',
          red: '#f04f4f',
          green: '#7fb77e',
          yellow: '#e7b33d',
          blue: '#6fb7c4',
          magenta: '#e3a455',
          cyan: '#62d2c3',
          white: '#efe7d3',
          brightBlack: '#5c7c85',
          brightRed: '#ff7a70',
          brightGreen: '#9bd39a',
          brightYellow: '#f3d27e',
          brightBlue: '#8fd0dc',
          brightMagenta: '#f2bb7a',
          brightCyan: '#8ee8dc',
          brightWhite: '#ffffff',
        },
      });
      term.open(host);
    } catch (err) {
      termVeil(true, 'Gagal memulai terminal', err && err.message ? String(err.message) : 'xterm.js tidak dapat diinisialisasi.');
      return false;
    }
    const FitCtor = window.FitAddon && window.FitAddon.FitAddon;
    if (typeof FitCtor === 'function') {
      try {
        const fit = new FitCtor();
        term.loadAddon(fit);
        t.fit = fit;
      } catch (_e) { t.fit = null; }
    }
    const LinksCtor = window.WebLinksAddon && window.WebLinksAddon.WebLinksAddon;
    if (typeof LinksCtor === 'function') {
      try {
        term.loadAddon(new LinksCtor((_event, uri) => {
          if (/^https?:\/\//i.test(String(uri || ''))) window.open(uri, '_blank', 'noopener,noreferrer');
        }));
      } catch (_e) { /* tautan opsional */ }
    }
    term.onData((data) => {
      termSend({ type: 'input', data });
    });
    t.term = term;
    t.created = true;
    const stage = $('#terminal-stage');
    if (stage && typeof ResizeObserver === 'function') {
      try {
        t.resizer = new ResizeObserver(() => termScheduleFit());
        t.resizer.observe(stage);
      } catch (_e) { t.resizer = null; }
    }
    return true;
  }

  function termCloseSocket() {
    const t = S.terminal;
    if (t.connectTimer) {
      clearTimeout(t.connectTimer);
      t.connectTimer = null;
    }
    termStopPing();
    const ws = t.ws;
    t.ws = null;
    t.state = 'idle';
    if (!ws) return;
    try {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      ws.close(1000, 'client');
    } catch (_e) { /* koneksi sudah tertutup */ }
  }

  function termConnect(manual = false) {
    const t = S.terminal;
    if (S.loggingOut || S.pageUnloading) return;
    if (t.ws && (t.ws.readyState === 0 || t.ws.readyState === 1)) return;
    if (!initTerminal()) return;
    if (t.connectTimer) {
      clearTimeout(t.connectTimer);
      t.connectTimer = null;
    }
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    let ws;
    try {
      ws = new WebSocket(`${proto}//${location.host}/ws/terminal`);
    } catch (err) {
      t.ws = null;
      t.state = 'closed';
      termSetStatus('Gagal terhubung');
      termVeil(true, 'Tidak dapat membuka terminal', err && err.message ? String(err.message) : 'WebSocket tidak dapat dibuat.');
      return;
    }
    t.ws = ws;
    t.state = 'connecting';
    termSetStatus('Menghubungkan…');
    termVeil(true, 'Menghubungkan terminal…', 'Membuka saluran WebSocket ke server.');
    ws.onopen = () => {
      if (S.terminal.ws !== ws) return;
      t.state = 'open';
      if (t.connectTimer) {
        clearTimeout(t.connectTimer);
        t.connectTimer = null;
      }
      termSetStatus('Terhubung');
      termStopPing();
      t.pingTimer = setInterval(() => {
        if (ws.readyState === 1) {
          try { ws.send(JSON.stringify({ type: 'ping' })); } catch (_e) { /* ping opsional */ }
        }
      }, 25000);
      if (manual) toast('Terminal tersambung.', 'ok', 2200);
      setTimeout(() => {
        termFit();
        if (t.term) t.term.focus();
      }, 30);
    };
    ws.onmessage = (ev) => {
      if (S.terminal.ws !== ws) return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch (_e) { return; }
      if (!msg || typeof msg !== 'object' || !msg.type) return;
      if (msg.type === 'output') {
        if (typeof msg.data === 'string' && t.term) t.term.write(msg.data);
        return;
      }
      if (msg.type === 'mode') {
        t.mode = msg.mode === 'full' ? 'full' : 'safe';
        syncTermBootFlags();
        applyTermModeUI();
        termVeil(false);
        termSetStatus('Terhubung');
        requestAnimationFrame(() => termFit());
        if (t.term) t.term.focus();
        return;
      }
      if (msg.type === 'error') {
        toast(String(msg.message || 'Terjadi kesalahan pada terminal.'), 'warn', 6500);
        return;
      }
      if (msg.type === 'exit') {
        // Safe Console mengirim event exit setiap perintah selesai; hanya Full Shell yang berarti sesi berakhir.
        if (t.mode === 'full') {
          const code = intOr(msg.code, 0);
          t.ws = null;
          t.state = 'closed';
          termStopPing();
          try {
            ws.onopen = null;
            ws.onmessage = null;
            ws.onerror = null;
            ws.onclose = null;
            ws.close(1000, 'shell exit');
          } catch (_e) { /* sudah tertutup */ }
          termSetStatus('Shell berakhir');
          termVeil(true, 'Shell berakhir', `Proses shell selesai dengan kode ${code}. Klik Sambung ulang untuk membuka sesi baru.`);
        }
        return;
      }
    };
    ws.onerror = () => { /* onclose menangani status koneksi */ };
    ws.onclose = (ev) => {
      if (S.terminal.ws !== ws) return;
      t.ws = null;
      t.state = 'closed';
      termStopPing();
      if (S.loggingOut || S.pageUnloading) return;
      const code = ev && typeof ev.code === 'number' ? ev.code : 1006;
      if (code === 4001) {
        S.loggingOut = true;
        termSetStatus('Sesi diakhiri');
        termVeil(true, 'Sesi diakhiri', 'Sesi login Anda telah dicabut atau berakhir. Mengalihkan ke halaman masuk…');
        setTimeout(redirectLogin, 900);
        return;
      }
      if (code === 4002) {
        termSetStatus('Menyambung ulang…');
        if (t.connectTimer) clearTimeout(t.connectTimer);
        t.connectTimer = setTimeout(() => {
          t.connectTimer = null;
          termConnect();
        }, 350);
        return;
      }
      if (code === 4401) {
        S.loggingOut = true;
        termSetStatus('Sesi tidak valid');
        termVeil(true, 'Sesi tidak valid', 'Silakan masuk kembali untuk membuka terminal. Mengalihkan…');
        setTimeout(redirectLogin, 300);
        return;
      }
      if (code === 4403) {
        termSetStatus('Koneksi ditolak');
        termVeil(true, 'Koneksi ditolak', 'Origin permintaan tidak diizinkan server. Muat ulang halaman dari alamat yang benar.');
        return;
      }
      if (code === 4408) {
        termSetStatus('Idle timeout');
        termVeil(true, 'Terminal ditutup karena idle', 'Tidak ada aktivitas dalam batas waktu. Klik Sambung ulang untuk membuka sesi baru.');
        return;
      }
      if (code === 1000) {
        termSetStatus('Terputus');
        termVeil(true, 'Terminal terputus', 'Koneksi terminal ditutup server. Klik Sambung ulang untuk membuka sesi baru.');
        return;
      }
      termSetStatus('Terputus');
      termVeil(true, 'Koneksi terminal terputus', `Koneksi terputus (kode ${code}). Klik Sambung ulang untuk mencoba lagi.`);
    };
  }

  async function activateTerminal() {
    if (!initTerminal()) return;
    applyTermModeUI();
    const t = S.terminal;
    const ws = t.ws;
    if (S.loggingOut || S.pageUnloading) return;
    if (!ws || (ws.readyState !== 0 && ws.readyState !== 1)) {
      if (t.connectTimer) {
        clearTimeout(t.connectTimer);
        t.connectTimer = null;
      }
      termConnect();
    }
    setTimeout(() => {
      termFit();
      if (t.term) t.term.focus();
    }, 60);
  }

  function termReconnect() {
    termCloseSocket();
    termVeil(true, 'Menyambung ulang…', 'Membuka koneksi terminal baru.');
    termConnect(true);
  }

  function termDisconnect() {
    termCloseSocket();
    termSetStatus('Terputus');
    termVeil(true, 'Terminal diputus', 'Koneksi terminal ditutup. Klik Sambung ulang untuk terhubung kembali.');
  }

  function onTermKey(key) {
    const map = {
      esc: '\x1b', tab: '\t', 'ctrl-c': '\x03', 'ctrl-l': '\x0c',
      up: '\x1b[A', down: '\x1b[B', left: '\x1b[D', right: '\x1b[C',
    };
    if (key === 'paste') {
      if (!S.terminal.ws || S.terminal.ws.readyState !== 1) {
        toast('Terminal belum terhubung.', 'warn', 2500);
        return;
      }
      if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function') {
        toast('Browser tidak mengizinkan akses clipboard. Gunakan Ctrl+V di area terminal.', 'warn', 4200);
        return;
      }
      navigator.clipboard.readText().then((text) => {
        const value = String(text || '');
        if (!value) { toast('Clipboard kosong.', 'info', 2000); return; }
        if (!termSend({ type: 'input', data: value })) {
          toast('Koneksi terminal tidak aktif.', 'warn', 2800);
          return;
        }
        if (S.terminal.term) S.terminal.term.focus();
      }).catch(() => {
        toast('Browser menolak akses clipboard. Gunakan Ctrl+V di area terminal.', 'warn', 4200);
      });
      return;
    }
    const seq = map[key];
    if (seq === undefined) return;
    if (!termSend({ type: 'input', data: seq })) {
      toast('Terminal belum terhubung.', 'warn', 2500);
      return;
    }
    if (S.terminal.term) S.terminal.term.focus();
  }

  async function onTermModeToggle(btn) {
    const cur = S.terminal.mode === 'full' ? 'full' : 'safe';
    if (cur === 'full') {
      if (btn) { btn.disabled = true; btn.textContent = 'Beralih…'; }
      termCloseSocket();
      try {
        const data = await api('/api/terminal/mode', { method: 'POST', body: { mode: 'safe' } });
        S.terminal.mode = data.mode === 'full' ? 'full' : 'safe';
        syncTermBootFlags();
        toast('Kembali ke Safe Console.', 'ok', 3600);
      } catch (err) {
        toast(err.message || 'Gagal beralih ke Safe Console.', 'error', 6200);
      } finally {
        applyTermModeUI();
        if (S.currentTab === 'terminal' && !S.loggingOut) termConnect();
      }
      return;
    }
    const fullAvail = Boolean(S.boot && S.boot.terminal && S.boot.terminal.full);
    if (!fullAvail) {
      toast('Full Shell hanya tersedia di POSIX (Linux/Termux). Gunakan Safe Console.', 'info', 5000);
      return;
    }
    const pw = await openPrompt({
      title: 'Aktifkan Full Shell',
      message: 'Full Shell menjalankan perintah bebas di server. Masukkan password akun untuk memverifikasi tindakan ini. Mode kembali ke Safe Console setelah keluar atau memilih Kembali ke Safe Console.',
      label: 'Password saat ini',
      type: 'password',
      okLabel: 'Aktifkan Full Shell',
      danger: true,
      required: true,
      placeholder: 'Password saat ini',
    });
    if (pw === null) return;
    if (!pw) { toast('Password wajib diisi.', 'warn'); return; }
    if (btn) { btn.disabled = true; btn.textContent = 'Memverifikasi…'; }
    termCloseSocket();
    try {
      const data = await api('/api/terminal/mode', { method: 'POST', body: { mode: 'full', password: pw } });
      S.terminal.mode = data.mode === 'full' ? 'full' : 'safe';
      syncTermBootFlags();
      toast(S.terminal.mode === 'full' ? 'Full Shell aktif untuk sesi ini.' : 'Mode tetap Safe Console.', S.terminal.mode === 'full' ? 'ok' : 'warn', 5200);
    } catch (err) {
      toast(err.message || 'Gagal mengaktifkan Full Shell.', 'error', 6500);
    } finally {
      applyTermModeUI();
      if (S.currentTab === 'terminal' && !S.loggingOut) termConnect();
    }
  }

  // ------------------------------------------------------------------------
  // WebSocket job: tutup rapi saat logout / unload
  // ------------------------------------------------------------------------
  function closeJobsWS() {
    if (S.jobsWsTimer) {
      clearTimeout(S.jobsWsTimer);
      S.jobsWsTimer = null;
    }
    if (S.jobsPing) {
      clearInterval(S.jobsPing);
      S.jobsPing = null;
    }
    const ws = S.jobsWs;
    S.jobsWs = null;
    if (!ws) return;
    try {
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      ws.close(1000, 'client');
    } catch (_e) { /* sudah tertutup */ }
  }

  function onLogoutClick(btn) {
    if (S.loggingOut) return;
    S.loggingOut = true;
    if (btn) btn.disabled = true;
    closeJobsWS();
    termCloseSocket();
    clearTimeout(S.terminal.resizeTimer);
    S.terminal.resizeTimer = null;
    api('/api/auth/logout', { method: 'POST', body: {} })
      .catch(() => {})
      .finally(() => { location.assign('/login'); });
  }

  // ------------------------------------------------------------------------
  // Delegasi klik global (data-act, subnav, tombol 2FA, tombol terminal)
  // ------------------------------------------------------------------------
  function actionError(err) {
    if (err instanceof ApiError && err.status === 401) return;
    toast(err && err.message ? err.message : 'Permintaan gagal.', 'error', 6000);
  }

  function withBusyCatch(btn, fn, label) {
    return withBusy(btn, async () => {
      try {
        await fn();
      } catch (err) {
        actionError(err);
      }
    }, label);
  }

  function onDocumentClick(ev) {
    const target = ev.target instanceof Element ? ev.target : null;
    if (!target) return;

    const twofaEl = target.closest('#twofa-box [data-twofa]');
    if (twofaEl) {
      ev.preventDefault();
      onTwofaAction(twofaEl.dataset.twofa || '', twofaEl);
      return;
    }
    const utilEl = target.closest('#util-subnav [data-util]');
    if (utilEl) {
      ev.preventDefault();
      go('utils', utilEl.dataset.util || '');
      return;
    }
    const settingsEl = target.closest('#settings-subnav [data-settings]');
    if (settingsEl) {
      ev.preventDefault();
      go('settings', settingsEl.dataset.settings || '');
      return;
    }
    const keyEl = target.closest('#term-keys [data-key]');
    if (keyEl) {
      ev.preventDefault();
      onTermKey(keyEl.dataset.key || '');
      return;
    }

    const actEl = target.closest('[data-act]');
    if (actEl) {
      const act = actEl.dataset.act || '';
      const id = actEl.dataset.id || '';
      switch (act) {
        case 'copy':
          ev.preventDefault();
          copyText(actEl.dataset.copy || '');
          return;
        case 'toggle-finding': {
          ev.preventDefault();
          const card = actEl.closest('.finding');
          if (card) {
            const open = card.classList.toggle('is-open');
            actEl.setAttribute('aria-expanded', open ? 'true' : 'false');
          }
          return;
        }
        case 'open-scan':
          ev.preventDefault();
          openScan(id);
          return;
        case 'cancel-scan':
          ev.preventDefault();
          cancelScan(id);
          return;
        case 'page': {
          ev.preventDefault();
          const list = actEl.dataset.list || '';
          if (!['scans', 'findings', 'assets'].includes(list)) return;
          const offset = Math.max(0, Number(actEl.dataset.offset) || 0);
          S[list].offset = offset;
          const loader = list === 'scans' ? loadScans : (list === 'findings' ? loadFindings : loadAssets);
          loader().then(() => {
            if (typeof window.scrollTo === 'function') window.scrollTo({ top: 0, behavior: 'smooth' });
          }).catch(actionError);
          return;
        }
        case 'show-severity':
          ev.preventDefault();
          S.findings.severity = actEl.dataset.sev || '';
          S.findings.offset = 0;
          go('findings');
          return;
        case 'findings-sev':
          ev.preventDefault();
          S.findings.severity = actEl.dataset.sev || '';
          S.findings.offset = 0;
          loadFindings().catch(actionError);
          return;
        case 'scan-tab':
          ev.preventDefault();
          if (S.modal) switchScanTab(actEl.dataset.tab || 'overview');
          return;
        case 'scan-report': {
          ev.preventDefault();
          const scanId = intOr(id, 0);
          if (S.modal) closeScanModal();
          S.reportPreselect = scanId || null;
          go('reports');
          return;
        }
        case 'nik-scan-export':
          ev.preventDefault();
          nikExportScan(actEl.dataset.scan, actEl.dataset.format || 'csv');
          return;
        case 'scope-del':
          ev.preventDefault();
          deleteScope(actEl.dataset.id);
          return;
        case 'ap-del':
          ev.preventDefault();
          deleteAuthProfile(actEl.dataset.name || '');
          return;
        case 'code-open':
          ev.preventDefault();
          loadCodeRecord(id);
          return;
        case 'diff-load': {
          ev.preventDefault();
          const fromVal = actEl.dataset.from || '';
          const toVal = actEl.dataset.to || '';
          const fromSel = $('#diff-from');
          const toSel = $('#diff-to');
          const hasOption = (sel, val) => sel && Array.from(sel.options || []).some((o) => o.value === String(val));
          if (!hasOption(fromSel, fromVal) || !hasOption(toSel, toVal)) {
            toast('Snapshot scan belum termuat. Muat ulang snapshot lalu coba lagi.', 'warn', 4000);
            return;
          }
          fromSel.value = String(fromVal);
          toSel.value = String(toVal);
          const form = $('#diff-form');
          if (form && typeof form.scrollIntoView === 'function') form.scrollIntoView({ behavior: 'smooth', block: 'center' });
          toast(`Pasangan scan #${fromVal} → #${toVal} dimuat ke formulir diff.`, 'info', 3400);
          return;
        }
        case 'mon-toggle':
          ev.preventDefault();
          toggleMonitor(id, actEl.dataset.enabled === '1', actEl);
          return;
        case 'mon-run':
          ev.preventDefault();
          runMonitor(id, actEl);
          return;
        case 'mon-del':
          ev.preventDefault();
          deleteMonitor(id);
          return;
        case 'ch-toggle':
          ev.preventDefault();
          toggleChannel(id, actEl.dataset.enabled === '1', actEl);
          return;
        case 'ch-test':
          ev.preventDefault();
          testChannel(id, actEl);
          return;
        case 'ch-del':
          ev.preventDefault();
          deleteChannel(id);
          return;
        case 'oob-pick':
          ev.preventDefault();
          oobPick(id);
          return;
        case 'oob-close':
          ev.preventDefault();
          oobClose(id);
          return;
        case 'tpl-toggle':
          ev.preventDefault();
          toggleTemplate(actEl.dataset.id || '', actEl.dataset.enabled === '1', actEl);
          return;
        case 'go-scans':
          ev.preventDefault();
          go('scans');
          return;
        case 'go-findings':
          ev.preventDefault();
          go('findings');
          return;
        case 'go-diff':
          ev.preventDefault();
          go('diff');
          return;
        case 'go-settings-oob':
          ev.preventDefault();
          go('settings', 'oob');
          return;
        case 'sess-revoke':
          ev.preventDefault();
          revokeSession(actEl.dataset.id);
          return;
        default:
          return;
      }
    }

    const tabEl = target.closest('[data-tab]');
    if (tabEl) {
      ev.preventDefault();
      go(tabEl.dataset.tab || 'dashboard');
    }
  }


  // ------------------------------------------------------------------------
  // Binding event statis + delegasi + init
  // ------------------------------------------------------------------------
  let eventsBound = false;

  function bindEvents() {
    if (eventsBound) return;
    eventsBound = true;

    const on = (sel, type, handler) => {
      const el = $(sel);
      if (el) el.addEventListener(type, handler);
      return el;
    };

    // ---- Chrome: rail, logout, delegasi global ----
    on('#menu-toggle', 'click', () => {
      const rail = $('#rail');
      if (rail && rail.classList.contains('is-open')) closeRail();
      else openRail();
    });
    on('#rail-scrim', 'click', closeRail);
    on('#logout-btn', 'click', (ev) => onLogoutClick(ev.currentTarget));
    document.addEventListener('click', onDocumentClick);
    window.addEventListener('resize', termScheduleFit);

    // ---- Tab Scan ----
    on('#scan-form', 'submit', onScanSubmit);
    on('#scan-profile', 'change', updateProfileBrief);
    on('#scan-history-status', 'change', (ev) => {
      S.scans.status = ev.currentTarget.value || '';
      S.scans.offset = 0;
      loadScans().catch(actionError);
    });
    const scanQ = $('#scan-history-q');
    if (scanQ) {
      scanQ.addEventListener('input', () => {
        S.scans.q = scanQ.value.trim();
        if (S.scans.timer) clearTimeout(S.scans.timer);
        S.scans.timer = setTimeout(() => {
          S.scans.timer = null;
          S.scans.offset = 0;
          loadScans().catch(actionError);
        }, 260);
      });
    }
    on('#scan-history-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadScans()));

    // ---- Tab Temuan ----
    const findingsQ = $('#findings-q');
    if (findingsQ) {
      findingsQ.addEventListener('input', () => {
        S.findings.q = findingsQ.value.trim();
        if (S.findings.timer) clearTimeout(S.findings.timer);
        S.findings.timer = setTimeout(() => {
          S.findings.timer = null;
          S.findings.offset = 0;
          loadFindings().catch(actionError);
        }, 260);
      });
    }
    on('#findings-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadFindings()));

    // ---- Tab Aset ----
    on('#assets-kind', 'change', (ev) => {
      S.assets.kind = ev.currentTarget.value || '';
      S.assets.offset = 0;
      loadAssets().catch(actionError);
    });
    const assetsQ = $('#assets-q');
    if (assetsQ) {
      assetsQ.addEventListener('input', () => {
        S.assets.q = assetsQ.value.trim();
        if (S.assets.timer) clearTimeout(S.assets.timer);
        S.assets.timer = setTimeout(() => {
          S.assets.timer = null;
          S.assets.offset = 0;
          loadAssets().catch(actionError);
        }, 260);
      });
    }
    on('#assets-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadAssets()));

    // ---- Tab NIK (offline) ----
    on('#nik-form', 'submit', (ev) => {
      ev.preventDefault();
      runNikBatch();
    });
    on('#nik-job-btn', 'click', () => runNikJob());
    on('#nik-example-btn', 'click', () => nikExample());
    on('#nik-clear-btn', 'click', () => nikClear());
    on('#nik-export-csv', 'click', () => nikExportCurrent('csv'));
    on('#nik-export-json', 'click', () => nikExportCurrent('json'));
    on('#nik-file', 'change', (ev) => {
      const input = ev.currentTarget;
      nikFileImport(input);
      input.value = '';
    });
    on('#nik-single-form', 'submit', (ev) => {
      ev.preventDefault();
      nikSingle();
    });
    on('#nik-region-form', 'submit', (ev) => {
      ev.preventDefault();
      nikRegionSearch();
    });

    // ---- Tab Recon: scope, auth profile, dork ----
    on('#scope-form', 'submit', onScopeSubmit);
    on('#scope-filter', 'change', () => loadScopes().catch(actionError));
    on('#scope-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadScopes()));
    on('#authprofile-form', 'submit', onAuthProfileSubmit);
    on('#ap-type', 'change', (ev) => renderApFields(ev.currentTarget.value));
    on('#dork-form', 'submit', (ev) => {
      ev.preventDefault();
      const btn = ev.currentTarget.querySelector('button[type="submit"]');
      runDork('dork-target', 'dork-type', '#dork-results', btn);
    });

    // ---- Tab Kode (SAST) ----
    on('#code-form', 'submit', onCodeSubmit);
    on('#code-history-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadCodeHistory()));

    // ---- Tab Diff & Monitor ----
    on('#diff-form', 'submit', onDiffSubmit);
    on('#diff-report-btn', 'click', () => onDiffReport());
    on('#diff-refresh-btn', 'click', (ev) => withBusyCatch(
      ev.currentTarget,
      () => Promise.all([loadDiffData(), loadMonitorsAndChannels()]),
    ));
    on('#monitor-form', 'submit', onMonitorSubmit);
    on('#monitor-run-due', 'click', (ev) => runMonitorsDue(ev.currentTarget));
    on('#channel-form', 'submit', onChannelSubmit);
    on('#ch-type', 'change', (ev) => renderChannelFields(ev.currentTarget.value));

    // ---- Tab OOB ----
    on('#oob-test-btn', 'click', (ev) => onOobTest(ev.currentTarget));
    on('#oob-refresh-btn', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadOob()));
    on('#oob-session-filter', 'change', () => onOobFilterChange().catch(actionError));
    on('#oob-show-closed', 'change', () => loadOob().catch(actionError));

    // ---- Tab Laporan ----
    on('#report-form', 'submit', onReportSubmit);
    on('#reports-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadReports()));

    // ---- Tab Template ----
    on('#tpl-filter-sev', 'change', () => renderTplList());
    on('#tpl-refresh', 'click', (ev) => withBusyCatch(ev.currentTarget, () => loadTemplates()));
    on('#tpl-validate-btn', 'click', (ev) => onTplValidate(ev.currentTarget));
    on('#tpl-form', 'submit', onTplSubmit);
    on('#tpl-zip', 'change', onTplZipChange);
    on('#tpl-url-form', 'submit', onTplUrlSubmit);

    // ---- Tab Utilitas ----
    on('#enc-encode-btn', 'click', () => runEncoder('encode'));
    on('#enc-decode-btn', 'click', () => runEncoder('decode'));
    on('#enc-copy-btn', 'click', () => {
      const out = $('#enc-output');
      copyText(out ? out.value : '', 'Hasil encode/decode disalin.');
    });
    on('#enc-all-btn', 'click', () => runEncoderAll('encode'));
    on('#enc-decode-all-btn', 'click', () => runEncoderAll('decode'));
    on('#jwt-inspect-btn', 'click', (ev) => onJwtInspect(ev.currentTarget));
    on('#hash-compute-btn', 'click', (ev) => onHashCompute(ev.currentTarget));
    on('#hash-identify-btn', 'click', (ev) => onHashIdentify(ev.currentTarget));
    on('#payload-load-btn', 'click', (ev) => withBusyCatch(ev.currentTarget, () => ensurePayloads(true), 'Memuat…'));
    on('#payload-category', 'change', () => {
      if (S.payloads.loaded) renderPayloads();
      else ensurePayloads().catch(actionError);
    });
    const payloadQ = $('#payload-q');
    if (payloadQ) {
      payloadQ.addEventListener('input', () => {
        if (payloadQTimer) clearTimeout(payloadQTimer);
        payloadQTimer = setTimeout(() => {
          payloadQTimer = null;
          if (S.payloads.loaded) renderPayloads();
          else ensurePayloads().catch(actionError);
        }, 140);
      });
    }
    on('#repeater-form', 'submit', onRepeaterSubmit);
    on('#login-test-form', 'submit', onLoginTestSubmit);
    on('#util-dork-form', 'submit', (ev) => {
      ev.preventDefault();
      const btn = ev.currentTarget.querySelector('button[type="submit"]');
      runDork('util-dork-target', 'util-dork-type', '#util-dork-results', btn);
    });

    // ---- Tab Pengaturan & keamanan akun ----
    on('#settings-scan-form', 'submit', onScanSettingsSubmit);
    on('#settings-oob-form', 'submit', onOobSettingsSubmit);
    on('#settings-integrations-form', 'submit', onIntegrationsSubmit);
    on('#change-username-form', 'submit', onChangeUsername);
    on('#change-password-form', 'submit', onChangePassword);
    on('#sessions-revoke-others', 'click', (ev) => revokeOtherSessions(ev.currentTarget));

    // ---- Tab Terminal ----
    on('#term-mode-btn', 'click', (ev) => onTermModeToggle(ev.currentTarget));
    on('#term-reconnect-btn', 'click', () => termReconnect());
    on('#term-clear-btn', 'click', () => {
      const term = S.terminal.term;
      if (term && typeof term.clear === 'function') {
        term.clear();
        if (typeof term.focus === 'function') term.focus();
      }
    });
    on('#term-close-btn', 'click', () => termDisconnect());

    const twofaBox = $('#twofa-box');
    if (twofaBox) {
      twofaBox.addEventListener('keydown', (ev) => {
        if (ev.key !== 'Enter') return;
        const t = ev.target;
        if (t && t.id === 'twofa-code') {
          ev.preventDefault();
          const confirmBtn = twofaBox.querySelector('[data-twofa="confirm"]');
          if (confirmBtn && !confirmBtn.disabled) confirmBtn.click();
        }
      });
    }

    // ---- Dialog detail scan ----
    const scanDlg = $('#scan-dialog');
    if (scanDlg) {
      scanDlg.addEventListener('click', (ev) => { if (ev.target === scanDlg) closeScanModal(); });
      scanDlg.addEventListener('close', () => { if (S.modal) S.modal = null; });
    }
    on('#scan-dialog-close', 'click', closeScanModal);

    // ---- Dialog prompt (openPrompt) ----
    const promptDlg = $('#prompt-dialog');
    const promptForm = $('#prompt-form');
    const closePrompt = () => closeDialog(promptDlg, 'cancel');
    on('#prompt-close', 'click', closePrompt);
    on('#prompt-cancel', 'click', closePrompt);
    if (promptForm) {
      promptForm.addEventListener('submit', (ev) => {
        ev.preventDefault();
        const field = $('#prompt-field');
        const input = $('#prompt-input');
        if (field && !field.hidden && input && typeof promptForm.reportValidity === 'function') {
          if (!promptForm.reportValidity()) return;
        }
        closeDialog(promptDlg, 'ok');
      });
    }
    if (promptDlg) {
      promptDlg.addEventListener('click', (ev) => { if (ev.target === promptDlg) closePrompt(); });
      promptDlg.addEventListener('close', () => {
        const resolve = S.dialog.promptResolve;
        S.dialog.promptResolve = null;
        if (!resolve) return;
        const field = $('#prompt-field');
        const input = $('#prompt-input');
        const ok = promptDlg.returnValue === 'ok';
        const value = (field && field.hidden) ? '' : (input ? input.value : '');
        resolve(ok ? value : null);
      });
    }

    // ---- Dialog konfirmasi (openConfirm) ----
    const confirmDlg = $('#confirm-dialog');
    const cancelConfirm = () => closeDialog(confirmDlg, 'cancel');
    on('#confirm-close', 'click', cancelConfirm);
    on('#confirm-cancel', 'click', cancelConfirm);
    on('#confirm-ok', 'click', () => closeDialog(confirmDlg, 'ok'));
    if (confirmDlg) {
      confirmDlg.addEventListener('click', (ev) => { if (ev.target === confirmDlg) cancelConfirm(); });
      confirmDlg.addEventListener('close', () => {
        const resolve = S.dialog.confirmResolve;
        S.dialog.confirmResolve = null;
        if (resolve) resolve(confirmDlg.returnValue === 'ok');
      });
    }

    // ---- Siklus hidup halaman: tutup soket & timer ----
    const teardown = () => {
      if (S.pageUnloading) return;
      S.pageUnloading = true;
      closeJobsWS();
      termCloseSocket();
      if (S.terminal.resizeTimer) {
        clearTimeout(S.terminal.resizeTimer);
        S.terminal.resizeTimer = null;
      }
    };
    window.addEventListener('beforeunload', teardown);
    window.addEventListener('pagehide', teardown);
    window.addEventListener('pageshow', (ev) => {
      if (!ev.persisted) return;
      S.pageUnloading = false;
      if (S.loggingOut) return;
      S.jobsWsRetry = 0;
      connectJobsWS();
      if (S.currentTab === 'terminal') termConnect();
    });
  }

  async function init() {
    try {
      const boot = await api('/api/bootstrap');
      S.boot = boot || {};
      S.csrf = S.boot.csrf_token || '';
      S.profiles = Array.isArray(S.boot.profiles) ? S.boot.profiles : [];
      setupChrome();
      setLiveFromList(Array.isArray(S.boot.active_scans) ? S.boot.active_scans : []);
      ensureNikInit();
      bindEvents();
      connectJobsWS();
      window.addEventListener('hashchange', () => {
        activateRoute().catch(actionError);
      });
      await activateRoute();
      if ('serviceWorker' in navigator && window.isSecureContext) {
        navigator.serviceWorker.register('/sw.js').catch(() => {});
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return;
      toast(err && err.message ? err.message : 'Gagal memuat panel Goods Eye.', 'error', 8000);
    }
  }

  init();
})();
