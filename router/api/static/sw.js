const safeLog = (message, data = null) => {
    const GADNET_HOSTNAME = '{{ GADNET_HOSTNAME }}';

    if (self.location.hostname === 'localhost' ||
        self.location.hostname === '127.0.0.1' ||
        self.location.hostname === GADNET_HOSTNAME ||
        self.location.hostname.endsWith('.' + GADNET_HOSTNAME) ||
        self.location.hostname.startsWith('192.168.') ||
        self.location.hostname.startsWith('10.')) {
        console.log(`[SW] ${message}`, data || '');
    }
};

const safeError = (message, error = null) => {
    const GADNET_HOSTNAME = '{{ GADNET_HOSTNAME }}';

    if (self.location.hostname === 'localhost' ||
        self.location.hostname === '127.0.0.1' ||
        self.location.hostname === GADNET_HOSTNAME ||
        self.location.hostname.endsWith('.' + GADNET_HOSTNAME) ||
        self.location.hostname.startsWith('192.168.') ||
        self.location.hostname.startsWith('10.')) {
        console.error(`[SW Error] ${message}`, error || '');
    } else {
        console.error(`[SW Error] ${message}`);
    }
};

const CACHE_VERSION = self.__SW_VERSION || '{{ SW_CACHE_VERSION }}';
const CACHE_NAME = `gadnet-zt-router-v${CACHE_VERSION}`;
const UI_LANGUAGE = (/-(en|pl)$/.exec(CACHE_VERSION) || [])[1] || 'en';

const MAX_CACHE_ENTRIES = 50;

let _powerMaintenance = false;

const CRITICAL_RESOURCES = [
    '/static/css/main.css',
    '/static/css/design-system.css',
    '/static/css/framework.css',
    '/static/css/lucide-icons.css',
    '/static/css/admin-header.css',
    '/static/css/admin-pages.css',
    '/static/css/toast-notifications.css',
    '/static/css/lock-screen.css',
    '/static/css/admin-certificates.css',
    '/static/js/config.js',
    '/static/js/i18n.js',
    '/static/js/lucide-icons.js',
    '/static/js/dom-builder.js',
    '/static/js/core/event-emitter.js',
    '/static/js/security-utils.js',
    '/static/js/shared-auth.js',
    '/static/js/core/api-client.js',
    '/static/js/theme-manager.js',
    '/static/js/webauthn-utils.js',
    '/static/js/toast-notifications.js',
    '/static/js/lock-screen.js',
    '/static/js/admin.js',
    '/static/js/admin-certificates.js',
    '/static/js/device.js',
    '/static/manifest.json',
    '/static/offline.html',
    '/static/offline.css'
];

const CACHEABLE_API_ENDPOINTS = [
    '/dashboard',
    '/devices',
    '/network/status'
];

const STALE_WHILE_REVALIDATE_ENDPOINTS = [
    '/admin/api/dashboard',
    '/admin/api/dashboard/aggregated',
    '/admin/api/zones',
    '/admin/api/network/topology',
    '/admin/api/session-policies/stats',
    '/admin/api/anomaly/stats'
    // NOTE: /admin/security/metrics and /admin/security/summary were removed —
];

const NEVER_CACHE_ENDPOINTS = [
    '/auth/login',
    '/auth/logout',
    '/webauthn/',
    '/credentials/',
    '/api/v1/push/',
    '/admin/api/sessions',
    '/admin/api/session-user',
    '/admin/api/remote-network',
    '/admin/api/audit',
    '/admin/api/devices/admin-device-info',
    '/generate-setup-qr'
];

self.addEventListener('install', event => {
    safeLog('[ServiceWorker] Installing version', CACHE_VERSION);

    event.waitUntil(
        caches.open(CACHE_NAME).then(async cache => {
            safeLog('[ServiceWorker] Caching critical resources');

            const results = await Promise.allSettled(
                CRITICAL_RESOURCES.map(async url => {
                    try {
                        const response = await fetch(url);
                        if (response.ok) {
                            await cache.put(url, response);
                        } else {
                            safeError('[ServiceWorker] Resource fetch not ok:', url + ' (' + response.status + ')');
                        }
                    } catch (err) {
                        safeError('[ServiceWorker] Resource fetch failed:', url);
                    }
                })
            );

            const failed = results.filter(r => r.status === 'rejected').length;
            if (failed > 0) {
                safeError('[ServiceWorker] Installation partial:', failed + ' resource(s) not cached');
            } else {
                safeLog('[ServiceWorker] Installation complete');
            }

            return self.skipWaiting();
        }).catch(error => {
            safeError('[ServiceWorker] Installation failed:', error);
        })
    );
});

self.addEventListener('activate', event => {
    safeLog('[ServiceWorker] Activating version', CACHE_VERSION);

    event.waitUntil(
        caches.keys()
            .then(cacheNames => {
                return Promise.all(
                    cacheNames.map(cacheName => {
                        if (cacheName !== CACHE_NAME) {
                            safeLog('[ServiceWorker] Deleting old cache:', cacheName);
                            return caches.delete(cacheName);
                        }
                    })
                );
            })
            .then(() => {
                safeLog('[ServiceWorker] Activation complete');
                return self.clients.claim();
            })
            .then(() => {
                if (!self.location.hostname.startsWith('admin.')) {
                    return;
                }

                return caches.open(CACHE_NAME).then(async cache => {
                    try {
                        const resp = await fetch('/admin/api/dashboard/aggregated', {
                            credentials: 'same-origin'
                        });
                        if (resp.ok) {
                            await cache.put('/admin/api/dashboard/aggregated', resp);
                            safeLog('[ServiceWorker] Warmed dashboard/aggregated');
                        }
                    } catch (_err) {
                    }
                });
            })
    );
});

self.addEventListener('fetch', event => {
    const request = event.request;
    const url = new URL(request.url);

    if (request.method !== 'GET' || request.cache === 'no-store') {
        return;
    }

    if (!url.protocol.startsWith('http')) {
        return;
    }

    if (url.origin === self.location.origin && (url.pathname === '/admin' || url.pathname === '/admin/')) {
        event.respondWith(fetch(request).catch(() => getOfflinePage()));
        return;
    }

    if (isNeverCacheEndpoint(url.pathname)) {
        safeLog('[ServiceWorker] Bypassing cache for sensitive endpoint:', url.pathname);
        return;
    }

    event.respondWith(
        handleFetchWithStrategy(request)
    );
});

function isValidResponse(request, response) {
    if (!response || !response.ok) return false;

    const url = new URL(request.url);
    const contentType = response.headers.get('content-type') || '';

    if (url.pathname.endsWith('.js') && !contentType.includes('javascript') && !contentType.includes('application/x-javascript') && contentType.includes('text/html')) {
        safeError('[ServiceWorker] Rejecting caching of HTML content for JS file:', url.pathname);
        return false;
    }
    if (url.pathname.endsWith('.css') && !contentType.includes('text/css') && contentType.includes('text/html')) {
        safeError('[ServiceWorker] Rejecting caching of HTML content for CSS file:', url.pathname);
        return false;
    }

    if (url.pathname.startsWith('/admin/api/') && !contentType.includes('application/json')) {
        safeError(`[ServiceWorker] Rejecting non-JSON response for admin API on ${self.location.hostname}:`, url.pathname);
        return false;
    }

    return true;
}

async function handleFetchWithStrategy(request) {
    try {
        const url = new URL(request.url);

        const adminSurface =
            request.destination === 'document' || url.pathname.startsWith('/admin/api/');
        if (_powerMaintenance && adminSurface) {
            return await networkFirstStrategy(request);
        }

        if (url.pathname.startsWith('/admin/api/')
            && isStaleWhileRevalidateEndpoint(url.pathname)
            && !isNeverCacheEndpoint(url.pathname)) {
            return await staleWhileRevalidateStrategyJsonOnly(request);
        }

        return await networkFirstStrategy(request);
    } catch (error) {
        safeError(`Fetch error for ${request.url}:`, error.message || error);

        if (request.destination === 'document') {
            return await getOfflinePage();
        }

        const cachedResponse = await caches.match(request);
        if (cachedResponse) {
            return cachedResponse;
        }

        return new Response(JSON.stringify({ error: 'Network error', offline: true }), {
            status: 408,
            statusText: 'Network error',
            headers: { 'Content-Type': 'application/json' }
        });
    }
}

async function networkFirstStrategy(request) {
    try {
        safeLog('[ServiceWorker] Network first for:', request.url);
        const networkResponse = await fetch(request);

        if (_powerMaintenance && networkResponse.ok) {
            _powerMaintenance = false;
            safeLog('[ServiceWorker] Power maintenance auto-cleared (server responded)');
        }

        if (networkResponse.ok && isValidResponse(request, networkResponse)) {
            const cache = await caches.open(CACHE_NAME);
            cache.put(request, networkResponse.clone());
            trimCache(CACHE_NAME, MAX_CACHE_ENTRIES);
        }

        const url = new URL(request.url);
        if (!networkResponse.ok && url.pathname.startsWith('/admin/api/')) {
            const ct = networkResponse.headers.get('content-type') || '';
            if (!ct.includes('application/json')) {
                return new Response(JSON.stringify({
                    error: networkResponse.statusText || 'Server error',
                    status: networkResponse.status
                }), {
                    status: networkResponse.status,
                    headers: { 'Content-Type': 'application/json' }
                });
            }
        }

        return networkResponse;

    } catch (error) {
        safeLog('[ServiceWorker] Network failed, trying cache:', request.url);

        if (_powerMaintenance) {
            const url = new URL(request.url);
            if (request.destination === 'document') {
                return await getOfflinePage();
            }
            if (url.pathname.startsWith('/admin/api/')) {
                return new Response(
                    JSON.stringify({ error: 'Device offline (power action)', offline: true }),
                    { status: 503, headers: { 'Content-Type': 'application/json' } }
                );
            }
        }

        const cachedResponse = await caches.match(request);

        if (cachedResponse) {
            const headers = new Headers(cachedResponse.headers);
            headers.set('X-Served-By', 'ServiceWorker-Cache');
            headers.set('X-Cache-Source', 'sw');

            return new Response(cachedResponse.body, {
                status: cachedResponse.status,
                statusText: cachedResponse.statusText,
                headers: headers
            });
        }

        throw error;
    }
}

async function staleWhileRevalidateStrategyJsonOnly(request) {
    const cache = await caches.open(CACHE_NAME);
    const cachedResponse = await cache.match(request);

    if (cachedResponse) {
        const cachedType = cachedResponse.headers.get('content-type') || '';
        if (!cachedType.includes('application/json')) {
            safeLog('[ServiceWorker] SWR cache holds non-JSON, bypassing:', request.url);
            return await networkFirstStrategy(request);
        }
    }

    const fetchPromise = fetch(request)
        .then(async networkResponse => {
            if (networkResponse.ok && isValidResponse(request, networkResponse)) {
                cache.put(request, networkResponse.clone());
                trimCache(CACHE_NAME, MAX_CACHE_ENTRIES);
                return networkResponse;
            }

            if ((networkResponse.status === 401 || networkResponse.status === 403)
                && !_powerMaintenance) {
                try {
                    await cache.delete(request);
                } catch (_e) { }

                if (networkResponse.status === 401) {
                    try {
                        const clientList = await self.clients.matchAll({ type: 'window' });
                        for (const client of clientList) {
                            client.postMessage({ type: 'AUTH_EXPIRED', url: request.url });
                        }
                    } catch (_e) { }
                }
            }
            return networkResponse;
        })
        .catch(error => {
            safeLog('[ServiceWorker] SWR background fetch failed:', error);
        });

    if (cachedResponse) {
        safeLog('[ServiceWorker] SWR (JSON) cache hit:', request.url);
        const headers = new Headers(cachedResponse.headers);
        headers.set('X-Served-By', 'ServiceWorker-SWR');
        headers.set('X-Cache-Source', 'sw');
        return new Response(cachedResponse.body, {
            status: cachedResponse.status,
            statusText: cachedResponse.statusText,
            headers,
        });
    }

    safeLog('[ServiceWorker] SWR (JSON) miss, awaiting network:', request.url);
    return fetchPromise;
}

const _CRITICAL_PATHS = new Set(CRITICAL_RESOURCES);
async function trimCache(cacheName, maxEntries) {
    const cache = await caches.open(cacheName);
    const keys = await cache.keys();
    const evictable = keys.filter((req) => {
        try {
            return !_CRITICAL_PATHS.has(new URL(req.url).pathname);
        } catch (_e) {
            return true;
        }
    });
    if (evictable.length > maxEntries) {
        const deleteCount = evictable.length - maxEntries;
        for (let i = 0; i < deleteCount; i++) {
            await cache.delete(evictable[i]);
        }
        safeLog(`[ServiceWorker] Cache trimmed: removed ${deleteCount} old entries`);
    }
}

function matchesEndpoints(pathname, list, { exactMatch = false } = {}) {
    return list.some(ep => (exactMatch && pathname === ep) || pathname.startsWith(ep));
}

const isStaleWhileRevalidateEndpoint = (p) => matchesEndpoints(p, STALE_WHILE_REVALIDATE_ENDPOINTS);
const isNeverCacheEndpoint = (p) => matchesEndpoints(p, NEVER_CACHE_ENDPOINTS);

async function getOfflinePage() {
    try {
        const cache = await caches.open(CACHE_NAME);
        const offlinePage = await cache.match('/static/offline.html');

        if (offlinePage) {
            const html = (await offlinePage.text())
                .replace('<html lang="en">', `<html lang="${UI_LANGUAGE}">`);
            return new Response(html, {
                status: offlinePage.status,
                headers: offlinePage.headers,
            });
        }

        return new Response(`
            <!DOCTYPE html>
            <html>
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Offline - GADNET - Router Zero Trust</title>
                <style>
                    body {
                        font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif;
                        background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
                        color: white;
                        margin: 0;
                        padding: 20px;
                        min-height: 100vh;
                        display: flex;
                        align-items: center;
                        justify-content: center;
                        text-align: center;
                    }
                    .container {
                        max-width: 400px;
                        padding: 40px;
                        background: rgba(255, 255, 255, 0.1);
                        border-radius: 16px;
                        border: 1px solid rgba(255, 255, 255, 0.1);
                    }
                    h1 { margin: 0 0 16px 0; font-size: 2rem; }
                    p { margin: 16px 0; opacity: 0.8; line-height: 1.5; }
                    .icon { margin-bottom: 24px; display: flex; justify-content: center; }
                    .icon svg { width: 48px; height: 48px; }
                    .retry-btn {
                        display: inline-block;
                        text-decoration: none;
                        background: #3b82f6;
                        color: white;
                        border: none;
                        padding: 12px 24px;
                        border-radius: 8px;
                        cursor: pointer;
                        font-size: 1rem;
                        margin-top: 24px;
                        transition: background 0.2s;
                    }
                    .retry-btn:hover {
                        background: #2563eb;
                    }
                </style>
            </head>
            <body>
                <div class="container">
                    <div class="icon"><svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg></div>
                    <h1>You're Offline</h1>
                    <p>GADNET - Router Zero Trust requires an internet connection for security features.</p>
                    <p>Please check your network connection and try again.</p>
                    <!-- SW-synthesized HTML: not served under the page CSP, but
                         we still avoid inline on* handlers. A link to "/" forces
                         a fresh navigation (the retry) without inline JS. -->
                    <a class="retry-btn" href="/">Retry Connection</a>
                </div>
            </body>
            </html>
        `, {
            headers: { 'Content-Type': 'text/html' }
        });

    } catch (error) {
        safeError('[ServiceWorker] Error creating offline page:', error);
        return new Response('Offline', { status: 503 });
    }
}

self.addEventListener('sync', event => {
    safeLog('[ServiceWorker] Background sync:', event.tag);

    if (event.tag === 'device-discovery') {
        event.waitUntil(syncDeviceDiscovery());
    }
});

async function syncDeviceDiscovery() {
    try {
        safeLog('[ServiceWorker] Syncing device discovery...');

        const pendingDiscoveries = await getFromIndexedDB('pendingDeviceDiscoveries') || [];

        if (pendingDiscoveries.length === 0) {
            safeLog('[ServiceWorker] No pending device discoveries to sync');
            return;
        }

        const syncResults = [];
        for (const discovery of pendingDiscoveries) {
            try {
                const response = await fetch('/admin/api/devices/discover', {
                    method: 'POST',
                    credentials: 'include',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(discovery.data)
                });

                if (response.ok) {
                    syncResults.push({ id: discovery.id, success: true });
                    safeLog(`[ServiceWorker] Successfully synced device discovery: ${discovery.id}`);
                } else {
                    syncResults.push({ id: discovery.id, success: false, error: response.status });
                    console.warn(`[ServiceWorker] Failed to sync device discovery: ${discovery.id} (${response.status})`);
                }
            } catch (error) {
                syncResults.push({ id: discovery.id, success: false, error: error.message });
                safeError(`[ServiceWorker] Error syncing device discovery: ${discovery.id}`, error);
            }
        }

        const remainingDiscoveries = pendingDiscoveries.filter(
            discovery => !syncResults.find(result => result.id === discovery.id && result.success)
        );

        await saveToIndexedDB('pendingDeviceDiscoveries', remainingDiscoveries);

        const syncedCount = syncResults.filter(result => result.success).length;
        safeLog(`[ServiceWorker] Device discovery sync completed: ${syncedCount}/${pendingDiscoveries.length} synced`);

    } catch (error) {
        safeError('[ServiceWorker] Device discovery sync failed:', error);
    }
}

async function getFromIndexedDB(key) {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open('gadnetDB', 1);

        request.onerror = () => reject(request.error);

        request.onsuccess = () => {
            const db = request.result;

            if (!db.objectStoreNames.contains('syncData')) {
                resolve(null);
                return;
            }

            const transaction = db.transaction(['syncData'], 'readonly');
            const store = transaction.objectStore('syncData');
            const getRequest = store.get(key);

            getRequest.onsuccess = () => {
                resolve(getRequest.result ? getRequest.result.value : null);
            };

            getRequest.onerror = () => reject(getRequest.error);
        };

        request.onupgradeneeded = (event) => {
            const db = event.target.result;
            if (!db.objectStoreNames.contains('syncData')) {
                db.createObjectStore('syncData', { keyPath: 'key' });
            }
        };
    });
}

async function saveToIndexedDB(key, value) {
    return new Promise((resolve, reject) => {
        const request = indexedDB.open('gadnetDB', 1);

        request.onerror = () => reject(request.error);

        request.onsuccess = () => {
            const db = request.result;
            const transaction = db.transaction(['syncData'], 'readwrite');
            const store = transaction.objectStore('syncData');
            const putRequest = store.put({ key, value, timestamp: Date.now() });

            putRequest.onsuccess = () => resolve();
            putRequest.onerror = () => reject(putRequest.error);
        };

        request.onupgradeneeded = (event) => {
            const db = event.target.result;
            if (!db.objectStoreNames.contains('syncData')) {
                db.createObjectStore('syncData', { keyPath: 'key' });
            }
        };
    });
}

const VAPID_NOTIFICATION_FIELD_WHITELIST = new Set([
    'title', 'body', 'tag', 'icon', 'badge', 'image', 'requireInteraction',
    'silent', 'timestamp', 'data', 'actions', 'dir', 'lang'
]);

const VAPID_ACTION_FIELD_WHITELIST = new Set(['action', 'title', 'icon']);

const DEFAULT_PUSH_TITLE = 'GADNET - Router Zero Trust';
const DEFAULT_PUSH_NOTIFICATION = {
    body: 'Check your security dashboard for details',
    icon: '/static/images/gadnet-logo-192x192.png',
    badge: '/static/images/icons/32/shield.png',
    requireInteraction: true
};

function _safeInternalPath(value) {
    if (typeof value !== 'string') return null;
    const path = value.trim();
    if (!path || path.length > 512) return null;
    if (!path.startsWith('/') || path.startsWith('//')) return null;
    if (path.includes('\\') || path.includes('..')) return null;
    return path;
}

function _utf8(bytes) {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
}

const PUSH_RECEIPT_ENDPOINT = '/api/v1/push/receipt';

async function _reportPushReceipt(receiptId, outcome, reason) {
    if (!receiptId) return;
    try {
        await fetch(PUSH_RECEIPT_ENDPOINT, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                receipt_id: receiptId,
                outcome,
                reason: reason ? String(reason).slice(0, 200) : undefined
            }),
            credentials: 'omit',
            keepalive: true
        });
    } catch (err) {
        safeError('[ServiceWorker] Push receipt post failed:', err);
    }
}

function _sanitizeNotificationOptions(plaintext) {
    let parsed;
    try {
        parsed = JSON.parse(plaintext);
    } catch (_e) {
        throw new Error('Decrypted payload is not JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('Decrypted payload must be a JSON object');
    }
    const title = typeof parsed.title === 'string' && parsed.title.length > 0 && parsed.title.length <= 200
        ? parsed.title
        : DEFAULT_PUSH_TITLE;
    const receiptId = typeof parsed.receipt_id === 'string' && parsed.receipt_id.length <= 128
        ? parsed.receipt_id
        : null;
    const opts = { ...DEFAULT_PUSH_NOTIFICATION };
    for (const [key, value] of Object.entries(parsed)) {
        if (!VAPID_NOTIFICATION_FIELD_WHITELIST.has(key)) continue;
        if (key === 'actions' && Array.isArray(value)) {
            opts.actions = value.slice(0, 3).map(a => {
                const out = {};
                for (const [k, v] of Object.entries(a || {})) {
                    if (VAPID_ACTION_FIELD_WHITELIST.has(k) && typeof v === 'string') {
                        out[k] = v.slice(0, 200);
                    }
                }
                return out;
            }).filter(a => a.action && a.title);
        } else if (key === 'title') {
        } else {
            opts[key] = value;
        }
    }
    return { title, options: opts, receiptId };
}

self.addEventListener('push', event => {
    if (!event.data) {
        safeError('[ServiceWorker] Push rejected: no payload');
        event.waitUntil(Promise.resolve());
        return;
    }

    const work = (async () => {
        let receiptId = null;
        try {
            const ab = event.data.arrayBuffer();
            const plaintext = _utf8(new Uint8Array(ab));
            const sanitized = _sanitizeNotificationOptions(plaintext);
            receiptId = sanitized.receiptId;
            await self.registration.showNotification(sanitized.title, sanitized.options);
            await _reportPushReceipt(receiptId, 'displayed');
        } catch (err) {
            safeError('[ServiceWorker] webpush_payload_rejected:', err);
            try {
                await self.registration.showNotification('GADNET alert', {
                    icon: DEFAULT_PUSH_NOTIFICATION.icon,
                    badge: DEFAULT_PUSH_NOTIFICATION.badge,
                    body: 'An alert could not be displayed. Open the panel to review it.',
                    tag: 'gadnet-undisplayable',
                    data: { url: '/admin' }
                });
            } catch (fallbackErr) {
                safeError('[ServiceWorker] fallback notification failed:', fallbackErr);
            }
            await _reportPushReceipt(receiptId, 'failed', err && err.message);
        }
    })();

    event.waitUntil(work);
});

const PUSH_REKEY_ENDPOINT = '/api/v1/push/rekey';

function _b64url(buffer) {
    if (!buffer) return '';
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

self.addEventListener('pushsubscriptionchange', event => {
    const work = (async () => {
        try {
            const oldSub = event.oldSubscription;
            if (!oldSub) {
                safeError('[ServiceWorker] pushsubscriptionchange without oldSubscription');
                return;
            }

            let newSub = event.newSubscription;
            if (!newSub) {
                const options = oldSub.options || {};
                newSub = await self.registration.pushManager.subscribe({
                    userVisibleOnly: true,
                    applicationServerKey: options.applicationServerKey
                });
            }
            if (!newSub) return;

            await fetch(PUSH_REKEY_ENDPOINT, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    old_endpoint: oldSub.endpoint,
                    old_auth: _b64url(oldSub.getKey('auth')),
                    endpoint: newSub.endpoint,
                    keys: {
                        p256dh: _b64url(newSub.getKey('p256dh')),
                        auth: _b64url(newSub.getKey('auth'))
                    }
                }),
                credentials: 'omit',
                keepalive: true
            });
        } catch (err) {
            safeError('[ServiceWorker] pushsubscriptionchange failed:', err);
        }
    })();

    event.waitUntil(work);
});

async function _openTarget(path) {
    try {
        const windowClients = await clients.matchAll({
            type: 'window',
            includeUncontrolled: true
        });
        const target = new URL(path, self.location.origin);
        for (const client of windowClients) {
            if (new URL(client.url).pathname === target.pathname && 'focus' in client) {
                return await client.focus();
            }
        }
    } catch (err) {
        safeError('[ServiceWorker] Could not match existing client:', err);
    }
    return clients.openWindow(path);
}

self.addEventListener('notificationclick', event => {
    safeLog('[ServiceWorker] Notification clicked:', event.action);

    event.notification.close();

    if (event.action === 'dismiss') {
        return;
    }

    const data = event.notification.data || {};
    const deepLink = _safeInternalPath(data.url);

    const fallback = event.action === 'view' ? '{{ WEBPUSH_PAGE_PATH }}' : '/';

    event.waitUntil(_openTarget(deepLink || fallback));
});

self.addEventListener('message', event => {
    safeLog('[ServiceWorker] Message received:', event.data);

    const d = event.data;
    if (!d || typeof d !== 'object') return;

    if (event.data.type === 'SKIP_WAITING') {
        self.skipWaiting();
    } else if (event.data.type === 'SET_VERSION') {
        self.__SW_VERSION = event.data.version;
        safeLog('[ServiceWorker] Version updated to:', event.data.version);
    } else if (event.data.type === 'GET_VERSION') {
        event.ports[0].postMessage({
            version: CACHE_VERSION,
            cacheName: CACHE_NAME
        });
    } else if (event.data.type === 'POWER_MAINTENANCE') {
        _powerMaintenance = !!event.data.on;
        safeLog('[ServiceWorker] Power maintenance mode:', _powerMaintenance);
        if (event.ports && event.ports[0]) {
            event.ports[0].postMessage({ powerMaintenance: _powerMaintenance });
        }
    } else if (event.data.type === 'CLEAR_CACHE') {
        event.waitUntil(
            caches.delete(CACHE_NAME).then(() => {
                safeLog('[ServiceWorker] Cache cleared (setup transition)');
                if (event.ports && event.ports[0]) {
                    event.ports[0].postMessage({ success: true });
                }
            })
        );
    }
});

safeLog('[ServiceWorker] Service Worker loaded, version:', CACHE_VERSION);
