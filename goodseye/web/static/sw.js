/* ==========================================================================
   Goods Eye v2 — Service Worker (PWA shell)
   Goods Eye · Developed by Geng

   Strategi:
   - Precache kerangka statis (CSS/JS/vendor/ikon/offline.html/manifest).
   - Navigasi (mode navigate): network-only, fallback offline.html saat jaringan
     putus. Halaman ber-sesi tidak pernah disimpan di cache.
   - Aset statis same-origin: cache-first + pembaruan di latar.
   - /api/, /ws/, /oob/, /healthz, /login, /logout, /sw.js, dan non-GET TIDAK
     pernah disimpan di cache.
   ========================================================================== */
'use strict';

const VERSION = 'v2.0.0';
const CACHE_NAME = `ge-${VERSION}`;
const OFFLINE_URL = '/offline.html';

const PRECACHE_URLS = [
  OFFLINE_URL,
  '/manifest.webmanifest',
  '/static/styles.css',
  '/static/app.js',
  '/static/vendor/xterm.css',
  '/static/vendor/xterm.js',
  '/static/vendor/addon-fit.js',
  '/static/vendor/addon-web-links.js',
  '/static/favicon.ico',
  '/static/icon-192.png',
  '/static/icon-512.png',
  '/apple-touch-icon.png',
];

const NEVER_CACHE_PREFIXES = [
  '/api/',
  '/ws/',
  '/oob/',
  '/login',
  '/logout',
  '/healthz',
  '/sw.js',
];

function isCacheablePath(pathname) {
  if (!pathname || !pathname.startsWith('/')) return false;
  for (const prefix of NEVER_CACHE_PREFIXES) {
    if (pathname === prefix || pathname.startsWith(prefix)) return false;
  }
  return true;
}

function isStaticAsset(pathname) {
  return pathname.startsWith('/static/')
    || pathname === '/manifest.webmanifest'
    || pathname === '/apple-touch-icon.png'
    || pathname === '/favicon.ico';
}

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    // Simpan satu per satu agar satu berkas yang gagal tidak menggagalkan seluruh precache.
    await Promise.all(PRECACHE_URLS.map(async (url) => {
      try {
        const req = new Request(url, { cache: 'reload' });
        const res = await fetch(req);
        if (res && res.ok) await cache.put(url, res);
      } catch (_err) {
        /* berkas opsional tidak tersedia saat instalasi */
      }
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(
      keys
        .filter((key) => key.startsWith('ge-') && key !== CACHE_NAME)
        .map((key) => caches.delete(key)),
    );
    if (self.registration.navigationPreload) {
      try { await self.registration.navigationPreload.disable(); } catch (_err) { /* opsional */ }
    }
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (data && data.type === 'SKIP_WAITING') {
    self.skipWaiting();
  }
});

async function handleNavigation(request) {
  const cache = await caches.open(CACHE_NAME);
  try {
    // Halaman ber-sesi selalu dari jaringan dan tidak pernah disimpan di cache.
    return await fetch(request);
  } catch (_err) {
    const offline = await cache.match(OFFLINE_URL);
    if (offline) return offline;
    return new Response(
      '<!doctype html><html lang="id"><meta charset="utf-8"><title>Offline · Goods Eye</title>'
      + '<body style="background:#0B1F26;color:#EFE7D3;font-family:Georgia,serif;padding:32px">'
      + '<h1>Goods Eye</h1><p>Server tidak dapat dijangkau dan halaman offline belum tersimpan.</p></body></html>',
      { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } },
    );
  }
}

async function handleStatic(event, request) {
  const cache = await caches.open(CACHE_NAME);
  const cached = await cache.match(request);
  const network = fetch(request).then(async (res) => {
    if (res && res.ok && res.type === 'basic') {
      await cache.put(request, res.clone());
    }
    return res;
  });
  if (cached) {
    // Perbarui salinan cache di latar tanpa menahan respons.
    event.waitUntil(network.catch(() => null));
    return cached;
  }
  try {
    return await network;
  } catch (_err) {
    return new Response('', { status: 504, statusText: 'Offline' });
  }
}

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  let url;
  try {
    url = new URL(request.url);
  } catch (_err) {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (!isCacheablePath(url.pathname)) return;

  if (request.mode === 'navigate') {
    event.respondWith(handleNavigation(request));
    return;
  }
  if (isStaticAsset(url.pathname)) {
    event.respondWith(handleStatic(event, request));
  }
});
