// Root-scoped Service Worker for offline PWA caching on GitHub Pages.
// Kept at repository root so its scope covers index.html without custom HTTP headers.
const CACHE_NAME = 'jarocho-pos-v7.0';
const ASSETS = [
  './',
  './index.html',
  './pwa/manifest.json',
  './pwa/icon.png',
  'https://cdn.tailwindcss.com',
  'https://unpkg.com/dexie@3.2.4/dist/dexie.js',
  'https://cdn.jsdelivr.net/npm/chart.js'
];

// Pre-cache core application shell and external dependencies during install
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(ASSETS))
  );
  self.skipWaiting();
});

// Remove outdated cache versions and claim active clients on activation
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    ).then(() => self.clients.claim())
  );
});

// Cache-first fetch strategy for same-origin GET requests; bypass POST and external API calls
self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  const reqUrl = new URL(event.request.url);
  if (reqUrl.origin !== self.location.origin) return;

  event.respondWith(
    caches.match(event.request).then(response => {
      return response || fetch(event.request);
    })
  );
});
