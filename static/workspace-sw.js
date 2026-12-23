// Offline shell only. Never cache notes, attachments, requests or other FSR pages.
const version = 'fsr-notebook-static-v1';
const files = ['workspace.html','workspace.js','workspace.css'].map(
  path => new URL(path, self.location.href).href
);
self.addEventListener('install', e => {
  e.waitUntil(caches.open(version).then(cache =>
    cache.addAll(files.map(url => new Request(url, {cache:'reload'})))));
});
self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith('fsr-notebook-static-') && name !== version) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});
self.addEventListener('fetch', e => {
  if (e.request.method !== 'GET' || !files.includes(e.request.url)) return;
  e.respondWith(caches.open(version).then(async cache =>
    (await cache.match(e.request)) || fetch(e.request)));
});
