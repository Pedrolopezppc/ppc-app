/* PPC App · service worker: la app abre al instante y funciona aunque la conexión sea mala.
   Los datos (Supabase) nunca se guardan aquí: siempre van y vienen del servidor. */
const VERSION = '202612041622';
const CACHE = 'ppc-' + VERSION;
const CORE = ['./', 'index.html', 'config.js', 'manifest.webmanifest', 'icons/logo.png', 'icons/brand.png', 'icons/icon-192.png', 'icons/icon-512.png', 'icons/apple-touch-icon.png', 'icons/favicon-32.png', 'icons/badge-96.png'];
self.addEventListener('install', e => { e.waitUntil(caches.open(CACHE).then(c => c.addAll(CORE)).then(() => self.skipWaiting())); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('ppc-') && k !== CACHE && k !== 'ppc-libs').map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const r = e.request; if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (/supabase\.(co|in)$/.test(u.hostname) || u.pathname.includes('/storage/') || u.pathname.includes('/rest/') || u.pathname.includes('/auth/')) return;
  if (u.origin === location.origin) {
    if (r.mode === 'navigate' || u.pathname.endsWith('/') || u.pathname.endsWith('index.html') || u.pathname.endsWith('config.js')) {
      e.respondWith(fetch(r).then(res => { const c = res.clone(); caches.open(CACHE).then(x => x.put(r, c)); return res; }).catch(() => caches.match(r).then(m => m || caches.match('index.html'))));
    } else e.respondWith(caches.match(r).then(m => m || fetch(r).then(res => { if (res.ok) { const c = res.clone(); caches.open(CACHE).then(x => x.put(r, c)); } return res; })));
    return;
  }
  if (/cdnjs\.cloudflare\.com|fonts\.(googleapis|gstatic)\.com/.test(u.hostname)) {
    e.respondWith(caches.open('ppc-libs').then(c => c.match(r).then(m => { const f = fetch(r).then(res => { if (res.ok || res.type === 'opaque') c.put(r, res.clone()); return res; }).catch(() => m); return m || f; })));
  }
});

/* Notificaciones (Web Push): la función «push» de Supabase envía {title, body, url, tag} cifrado */
self.addEventListener('push', e => {
  let d = {}; try { d = e.data ? e.data.json() : {}; } catch (x) { d = { title: 'PPC', body: e.data ? e.data.text() : '' }; }
  const opts = { body: d.body || '', icon: 'icons/icon-192.png', badge: 'icons/badge-96.png', tag: d.tag || undefined, renotify: !!d.tag, data: { url: d.url || './' }, lang: 'es' };
  e.waitUntil(Promise.all([
    self.registration.showNotification(d.title || 'PPC Training Lab', opts),
    self.navigator && self.navigator.setAppBadge ? self.navigator.setAppBadge().catch(() => {}) : Promise.resolve()
  ]));
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  const target = new URL((e.notification.data && e.notification.data.url) || './', self.registration.scope);
  const hash = target.hash || '';
  e.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then(list => {
    const c = list.find(w => w.url.startsWith(self.registration.scope)) || list[0];
    if (c) { c.postMessage({ ppcNav: hash }); return c.focus ? c.focus() : c; }
    return self.clients.openWindow(self.registration.scope + hash);
  }));
});
