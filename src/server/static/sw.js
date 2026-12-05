const CACHE_VERSION = '__PROJECT_VERSION__';
const CACHE_NAME = `wordlist-cache-${CACHE_VERSION}`;
const STRINGS_CACHE = 'wordlist-offline-strings';
const STATIC_ASSETS = ['static/css/common.css', 'static/css/components.css', 'static/css/public.css', 'static/js/app.js', 'static/icon.svg', 'static/icons/favicon-16.png', 'static/icons/favicon-32.png', 'static/icons/icon-72.png', 'static/icons/icon-96.png', 'static/icons/icon-128.png', 'static/icons/icon-144.png', 'static/icons/icon-152.png', 'static/icons/icon-180.png', 'static/icons/icon-192.png', 'static/icons/icon-384.png', 'static/icons/icon-512.png', 'static/icons/icon-maskable-192.png', 'static/icons/icon-maskable-512.png', 'static/icons/shortcut-preferences.png', 'static/splash/iphone-1179x2556.png', 'static/splash/iphone-1284x2778.png'];
const APP_SHELL = STATIC_ASSETS.map((path) => new URL(`${path}?v=${CACHE_VERSION}`, self.registration.scope).toString());
const NAV_TIMEOUT_MS = 8000;
const CACHE_MAX_BYTES = 50 * 1024 * 1024;
const STATIC_CACHE_MAX_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const CACHE_STORED_AT_HEADER = 'X-Wordlist-Cache-Stored-At';
const CACHE_SIZE_HEADER = 'X-Wordlist-Cache-Size';
let cacheWriteQueue = Promise.resolve();
const DEFAULT_STRINGS = {
  lang: 'en',
  dir: 'ltr',
  title: 'Offline',
  heading: 'You are offline',
  message: 'This page could not be loaded and no cached copy is available. Check your connection and try again.',
  unavailable_title: 'Unavailable',
  unavailable_heading: 'This page could not be loaded',
  unavailable_message: 'The site did not respond. It may be restarting; this page tries again automatically.',
  reload: 'Reload',
};

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    try {
      const cache = await caches.open(CACHE_NAME);
      await Promise.all(APP_SHELL.map(async (asset) => {
        try {
          const request = new Request(asset, { cache: 'reload' });
          const response = await fetch(request);
          if (response.ok && !response.redirected) await storeCacheEntry(cache, request, response);
        } catch {}
      }));
    } catch {}
    if (!self.registration.active) await self.skipWaiting();
  })());
});

self.addEventListener('message', (event) => {
  if (event.data?.type === 'SKIP_WAITING') event.waitUntil(self.skipWaiting());
  if (event.data?.type === 'OFFLINE_VARIANT' && /^[a-z]+\.[a-z0-9-]+\.[a-f0-9]{16}$/.test(event.data.variant)) {
    event.waitUntil(caches.open(CACHE_NAME).then(async (cache) => {
      const key = new URL('/__offline/current-variant', self.location.origin).toString();
      const stored = await cache.match(key);
      const storedAt = Number(stored?.headers.get('X-Offline-Variant-Updated-At') || 0);
      const loadedAt = Number(event.data.loadedAt || 0);
      if (storedAt > loadedAt) return;
      await cache.put(key, new Response(event.data.variant, {
        headers: { 'X-Offline-Variant-Updated-At': String(Math.max(loadedAt, Date.now())) },
      }));
    }));
  }
});

self.addEventListener('activate', (event) => {
  event.waitUntil(Promise.all([
    caches.keys().then((keys) => Promise.all(keys.filter((key) => key.startsWith('wordlist-cache-') && key !== CACHE_NAME).map((key) => caches.delete(key)))),
    self.clients.claim(),
  ]));
});

function fetchWithTimeout(request, timeout) {
  const controller = new AbortController();
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      const error = new Error('navigation timeout');
      error.navigationTimeout = true;
      reject(error);
    }, timeout);
  });
  return Promise.race([fetch(request, { signal: controller.signal }), timeoutPromise]).finally(() => clearTimeout(timer));
}

async function fetchNavigation(request) {
  const deadline = Date.now() + NAV_TIMEOUT_MS;
  try {
    return await fetchWithTimeout(request, NAV_TIMEOUT_MS);
  } catch (error) {
    if (error?.navigationTimeout) throw error;
    const remaining = deadline - Date.now();
    if (remaining <= 0) throw error;
    return fetchWithTimeout(request, remaining);
  }
}

function escaped(text) {
  return String(text).replace(/[&<>\"]/g, (character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[character]));
}

function offlineKey(variant, url) {
  const key = new URL(`/__offline/${variant}${url.pathname}${url.search}`, self.location.origin);
  return new Request(key.toString());
}

async function currentVariant(cache) {
  const key = new URL('/__offline/current-variant', self.location.origin).toString();
  const stored = await cache.match(key);
  return stored ? (await stored.text()).trim() : '';
}

async function deleteOfflineCopies(cache, url) {
  for (const key of await cache.keys()) {
    const path = new URL(key.url).pathname;
    if (!path.startsWith('/__offline/')) continue;
    const rest = path.slice('/__offline/'.length);
    const slash = rest.indexOf('/');
    if (slash > 0 && rest.slice(slash) === url.pathname && new URL(key.url).search === url.search) await cache.delete(key);
  }
}

function cacheEntrySize(response) {
  const recordedSize = Number(response.headers.get(CACHE_SIZE_HEADER));
  if (Number.isSafeInteger(recordedSize) && recordedSize >= 0) return recordedSize;
  const declaredSize = Number(response.headers.get('Content-Length'));
  return Number.isSafeInteger(declaredSize) && declaredSize >= 0 ? declaredSize : 0;
}

function cacheEntryStoredAt(response) {
  const storedAt = Number(response.headers.get(CACHE_STORED_AT_HEADER));
  return Number.isFinite(storedAt) && storedAt > 0 ? storedAt : 0;
}

function responseWithoutCacheMetadata(response) {
  const headers = new Headers(response.headers);
  headers.delete(CACHE_STORED_AT_HEADER);
  headers.delete(CACHE_SIZE_HEADER);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}

async function cachedResponse(cache, request, isStatic) {
  const response = await cache.match(request);
  if (!response) return null;
  if (isStatic) {
    const storedAt = cacheEntryStoredAt(response);
    if (!storedAt || Date.now() - storedAt > STATIC_CACHE_MAX_AGE_MS) {
      await cache.delete(request);
      return null;
    }
  }
  return response;
}

async function storeCacheEntry(cache, request, response) {
  const operation = cacheWriteQueue.then(() => storeCacheEntryNow(cache, request, response));
  cacheWriteQueue = operation.catch(() => false);
  return operation;
}

async function storeCacheEntryNow(cache, request, response) {
  let body;
  let size;
  try {
    body = await response.clone().arrayBuffer();
    size = body.byteLength;
  } catch {
    return false;
  }
  if (size > CACHE_MAX_BYTES) {
    await cache.delete(request).catch(() => {});
    return false;
  }
  if (size >= 1024 * 1024 && navigator.storage?.estimate) {
    try {
      const estimate = await navigator.storage.estimate();
      if (estimate.quota && estimate.usage + size > estimate.quota * 0.9) return false;
    } catch {}
  }

  const entries = await cache.keys();
  const cachedEntries = [];
  let totalSize = 0;
  for (const entry of entries) {
    const cached = await cache.match(entry);
    if (!cached) continue;
    const storedAt = cacheEntryStoredAt(cached);
    const cachedIsStatic = new URL(entry.url).pathname.includes('/static/');
    if (cachedIsStatic && (!storedAt || Date.now() - storedAt > STATIC_CACHE_MAX_AGE_MS)) {
      await cache.delete(entry);
      continue;
    }
    if (entry.url === request.url) continue;
    const entrySize = cacheEntrySize(cached);
    totalSize += entrySize;
    cachedEntries.push({ request: entry, size: entrySize, storedAt });
  }

  cachedEntries.sort((left, right) => left.storedAt - right.storedAt);
  while (totalSize + size > CACHE_MAX_BYTES && cachedEntries.length > 0) {
    const oldest = cachedEntries.shift();
    await cache.delete(oldest.request);
    totalSize -= oldest.size;
  }
  if (totalSize + size > CACHE_MAX_BYTES) return false;

  const headers = new Headers(response.headers);
  headers.delete('Content-Encoding');
  headers.delete('Content-Length');
  headers.delete('Content-Range');
  headers.set(CACHE_STORED_AT_HEADER, String(Date.now()));
  headers.set(CACHE_SIZE_HEADER, String(size));
  try {
    await cache.put(request, new Response(body, { status: response.status, statusText: response.statusText, headers }));
    return true;
  } catch {
    return false;
  }
}

async function offlineFallbackResponse(url) {
  let strings = DEFAULT_STRINGS;
  try {
    const scope = self.registration.scope;
    const cache = await caches.open(STRINGS_CACHE);
    const stored = await cache.match(new URL('offline-strings.json', scope).toString());
    if (stored) strings = { ...DEFAULT_STRINGS, ...await stored.json() };
  } catch {
    strings = DEFAULT_STRINGS;
  }
  const scope = escaped(self.registration.scope);
  const offline = self.navigator.onLine === false;
  const title = offline ? strings.title : strings.unavailable_title;
  const heading = offline ? strings.heading : strings.unavailable_heading;
  const message = offline ? strings.message : strings.unavailable_message;
  const targetURL = url || new URL(self.registration.scope);
  const target = escaped(targetURL.pathname + targetURL.search);
  const body = '<!doctype html><html lang="' + escaped(strings.lang) + '" dir="' + escaped(strings.dir) + '"><head><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark light">'
    + '<meta http-equiv="refresh" content="10"><title>' + escaped(title) + '</title>'
    + '<link rel="stylesheet" href="' + scope + 'static/css/common.css?v=' + encodeURIComponent(CACHE_VERSION) + '"></head><body><main class="container container-sm page-content">'
    + '<h1>' + escaped(heading) + '</h1><p>' + escaped(message) + '</p><p><a class="btn btn-primary" href="' + target + '">' + escaped(strings.reload) + '</a></p></main></body></html>';
  return new Response(body, { status: 503, statusText: 'Service Unavailable', headers: { 'Content-Type': 'text/html; charset=utf-8' } });
}

self.addEventListener('fetch', (event) => {
  const { request } = event;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;

  const scopePath = new URL(self.registration.scope).pathname;
  if (!url.pathname.startsWith(scopePath)) return;
  const localPath = '/' + url.pathname.slice(scopePath.length);
  if (localPath.startsWith('/api/')) return;

  if (request.mode === 'navigate') {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      try {
        const response = await fetchNavigation(request);
        if (response.ok && !response.redirected && response.headers.get('X-Offline-Cache') === 'public') {
          try {
            const variant = response.headers.get('X-Offline-Variant');
            if (!variant || !/^[a-z]+\.[a-z0-9-]+\.[a-f0-9]{16}$/.test(variant)) {
              await deleteOfflineCopies(cache, url);
              return response;
            }
            const stored = await storeCacheEntry(cache, offlineKey(variant, url), response);
            if (stored) {
              const marker = new URL('/__offline/current-variant', self.location.origin).toString();
              await cache.put(marker, new Response(variant, {
                headers: { 'X-Offline-Variant-Updated-At': String(Date.now()) },
              }));
            } else {
              await deleteOfflineCopies(cache, url);
            }
          } catch {}
        } else {
          await deleteOfflineCopies(cache, url).catch(() => {});
        }
        return response;
      } catch {
        try {
          const variant = await currentVariant(cache);
          const cached = variant ? await cachedResponse(cache, offlineKey(variant, url), false) : null;
          if (cached) return responseWithoutCacheMetadata(cached);
        } catch {}
        return offlineFallbackResponse(url);
      }
    })().catch(() => offlineFallbackResponse(url)));
    return;
  }

  if (localPath === '/static/css/runtime.css') {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cachedResponse(cache, request, true);
      try {
        const response = await fetch(request);
        if (response.ok && !response.redirected) {
          await storeCacheEntry(cache, request, response);
          const keys = await cache.keys();
          await Promise.all(keys.filter((key) => {
            const keyURL = new URL(key.url);
            return keyURL.pathname === url.pathname && key.url !== request.url;
          }).map((key) => cache.delete(key)));
        }
        return response;
      } catch {
        return cached ? responseWithoutCacheMetadata(cached) : new Response('', { status: 504, statusText: 'Gateway Timeout' });
      }
    })().catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  if (localPath.startsWith('/static/')) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cachedResponse(cache, request, true);
      if (cached) return responseWithoutCacheMetadata(cached);
      try {
        const response = await fetch(request);
        if (response.ok && !response.redirected) {
          try {
            await storeCacheEntry(cache, request, response);
          } catch {}
        }
        return response;
      } catch {
        return new Response('', { status: 504, statusText: 'Gateway Timeout' });
      }
    })().catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
    return;
  }

  event.respondWith(fetch(request).catch(() => new Response('', { status: 504, statusText: 'Gateway Timeout' })));
});
