const CACHE_NAME = 'khh-pwa-shell-v1';
const APP_ROOT = new URL('./', self.registration.scope).href;

// Cache only the app shell. Supabase, Realtime, and app data requests are
// deliberately left untouched and continue to use the normal network.
self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    await cache.add(APP_ROOT);
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const names = await caches.keys();
    await Promise.all(names
      .filter((name) => name.startsWith('khh-pwa-shell-') && name !== CACHE_NAME)
      .map((name) => caches.delete(name)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET' || request.mode !== 'navigate') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;

  event.respondWith((async () => {
    try {
      const response = await fetch(request);
      if (response && response.ok) {
        const cache = await caches.open(CACHE_NAME);
        await cache.put(APP_ROOT, response.clone());
      }
      return response;
    } catch (error) {
      const cached = await caches.match(APP_ROOT);
      return cached || new Response(
        'Aplikasi belum tersedia secara offline. Sambungkan internet lalu buka kembali.',
        { status: 503, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }
      );
    }
  })());
});