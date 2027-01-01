'use strict';

(function () {
    var ROUTE_PAGE_MAP = {
        '/admin': 'dashboard',
        '/admin/': 'dashboard',
        '/admin/network-map': 'network-map',
        '/admin/audit-logs': 'audit-logs',
        '/admin/settings': 'settings',
        '/admin/plugins': 'plugins',
        '/admin/devices': 'devices',
        '/admin/traffic-destinations': 'traffic-destinations',
        '/admin/zones': 'zones',
        '/admin/wifi': 'wifi',
        '/admin/ports': 'ports',
        '/admin/smart-home': 'smart-home',
        '/admin/cameras': 'cameras',
        '/admin/printing': 'printing',
        '/admin/connection-rules': 'connection-rules',
        '/admin/dns-filter': 'dns-filter',
        '/admin/ai-access': 'ai-access',
        '/admin/internet-access': 'internet-access',
        '/admin/remote-network': 'remote-network',
        '/admin/anomaly': 'anomaly',
        '/admin/active-sessions': 'sessions',
        '/admin/session-policies': 'session-policies',
        '/admin/users': 'users',
        '/admin/roles': 'roles',
        '/admin/credentials': 'credentials',
        '/admin/certificates': 'certificates',
        '/admin/est': 'est',
        '/admin/federation': 'federation',
        '/admin/pqc-status': 'pqc-status',
        '/admin/recovery': 'recovery',
        '/admin/sni-mode': 'sni-mode',
        '/admin/privacy': 'privacy',
        '/admin/network-access': 'network-access',
        '/admin/push-protection': 'push-protection'
    };

    var DOWNLOADABLE_EXTENSIONS = [
        '.pem', '.crt', '.cer', '.der', '.p12', '.pfx',
        '.csv', '.json', '.log', '.txt',
        '.zip', '.tar', '.tar.gz', '.tgz', '.gz'
    ];

    var STATE_SIGNATURE = 'gadnetAdminRouter';
    var inFlightController = null;
    var progressEl = null;

    function debugLog( ) {
        if (window.DEBUG_MODE) {
            try {
                var args = Array.prototype.slice.call(arguments);
                args.unshift('[admin-router]');
                console.log.apply(console, args);
            } catch (e) {
            }
        }
    }

    function getCspNonce() {
        var nonceMeta = document.querySelector('meta[name="csp-nonce"]');
        if (nonceMeta && nonceMeta.content) {
            return nonceMeta.content;
        }
        var noncedScript = document.querySelector('script[nonce]');
        if (noncedScript && noncedScript.nonce) {
            return noncedScript.nonce;
        }
        return '';
    }

    function pathFor(url) {
        try {
            var parsed = new URL(url, window.location.origin);
            return parsed.pathname.replace(/\/+$/, '') || '/';
        } catch (e) {
            return '';
        }
    }

    function pageForUrl(url) {
        var path = pathFor(url);
        if (ROUTE_PAGE_MAP[path] !== undefined) {
            return ROUTE_PAGE_MAP[path];
        }
        if (ROUTE_PAGE_MAP[path + '/'] !== undefined) {
            return ROUTE_PAGE_MAP[path + '/'];
        }
        return null;
    }

    function hasDownloadableExtension(href) {
        var lower = href.toLowerCase().split('?')[0].split('#')[0];
        for (var i = 0; i < DOWNLOADABLE_EXTENSIONS.length; i++) {
            if (lower.endsWith(DOWNLOADABLE_EXTENSIONS[i])) {
                return true;
            }
        }
        return false;
    }

    function shouldHandleClick(event, anchor) {
        if (event.defaultPrevented) { return false; }
        if (event.button !== undefined && event.button !== 0) { return false; }
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
            return false;
        }
        if (!anchor || !anchor.href) { return false; }
        if (anchor.target) { return false; }
        if (anchor.hasAttribute('download')) { return false; }
        if (anchor.hasAttribute('data-router-skip')) { return false; }
        if (anchor.getAttribute('rel') === 'external') { return false; }
        if (anchor.origin !== window.location.origin) { return false; }

        var path = pathFor(anchor.href);
        if (!path || path.indexOf('/admin') !== 0) { return false; }
        if (path === '/admin' || path === '/admin/') { return false; }
        if (hasDownloadableExtension(anchor.href)) { return false; }

        return true;
    }

    function progressStart() {
        if (progressEl && progressEl.parentNode) {
            progressEl.parentNode.removeChild(progressEl);
        }
        progressEl = document.createElement('div');
        progressEl.className = 'admin-router-progress';
        progressEl.setAttribute('aria-hidden', 'true');
        document.body.appendChild(progressEl);
        void progressEl.offsetWidth;
        progressEl.classList.add('is-loading');
    }

    function progressDone() {
        if (!progressEl) { return; }
        progressEl.classList.remove('is-loading');
        progressEl.classList.add('is-done');
        var el = progressEl;
        setTimeout(function () {
            if (el && el.parentNode) {
                el.parentNode.removeChild(el);
            }
            if (progressEl === el) {
                progressEl = null;
            }
        }, 400);
    }

    function setActiveSidebarLink(page) {
        var sidebar = document.getElementById('adminSidebar');
        if (!sidebar) { return; }
        var links = sidebar.querySelectorAll('.sidebar-link');
        for (var i = 0; i < links.length; i++) {
            var link = links[i];
            if (link.tagName !== 'A') { continue; }
            var linkPage = pageForUrl(link.href);
            if (page && linkPage === page) {
                link.classList.add('active');
                link.setAttribute('aria-current', 'page');
            } else {
                link.classList.remove('active');
                link.removeAttribute('aria-current');
            }
        }
    }

    function scriptKey(scriptEl) {
        if (!scriptEl.src) { return null; }
        try {
            var url = new URL(scriptEl.src, window.location.origin);
            url.search = '';
            return url.pathname + (url.search || '');
        } catch (e) {
            return scriptEl.src;
        }
    }

    function collectLoadedScriptKeys() {
        var keys = {};
        var scripts = document.querySelectorAll('script[src]');
        for (var i = 0; i < scripts.length; i++) {
            var key = scriptKey(scripts[i]);
            if (key) { keys[key] = true; }
        }
        return keys;
    }

    function pageStylesheets(doc) {
        const start = doc.getElementById('admin-page-styles-start');
        const end = doc.getElementById('admin-page-styles-end');
        if (!start || !end) return null;
        const links = [];
        for (let node = start.nextElementSibling; node && node !== end; node = node.nextElementSibling) {
            if (node.matches('link[rel="stylesheet"][href]')) links.push(node);
        }
        return { end, links };
    }

    function syncPageStylesheets(doc) {
        const current = pageStylesheets(document);
        const incoming = pageStylesheets(doc);
        if (!current || !incoming) return;

        const unused = new Set(current.links);
        let anchor = current.end;
        for (const source of incoming.links.slice().reverse()) {
            const href = source.getAttribute('href');
            const media = source.getAttribute('media');
            let link = current.links.find(node => unused.has(node) &&
                node.getAttribute('href') === href && node.getAttribute('media') === media);
            if (link) {
                unused.delete(link);
            } else {
                link = document.createElement('link');
                link.rel = 'stylesheet';
                link.href = href;
                if (media !== null) link.media = media;
            }
            if (link.nextElementSibling !== anchor) document.head.insertBefore(link, anchor);
            anchor = link;
        }
        for (const link of unused) link.remove();
    }

    function extractCspNonce(cspHeader) {
        if (!cspHeader) { return ''; }
        var match = /'nonce-([A-Za-z0-9+\/=_-]+)'/.exec(cspHeader);
        return match ? match[1] : '';
    }

    function isSameOriginStaticSrc(srcUrl) {
        if (!srcUrl) { return false; }
        try {
            var parsed = new URL(srcUrl, window.location.origin);
            return parsed.origin === window.location.origin &&
                parsed.pathname.indexOf('/static/') === 0;
        } catch (e) {
            return false;
        }
    }

    function isTrustedScript(src, trustedNonce) {
        if (src.src && isSameOriginStaticSrc(src.getAttribute('src') || src.src)) {
            return true;
        }
        var arrived = src.nonce || src.getAttribute('nonce') || '';
        return !!(arrived && trustedNonce && arrived === trustedNonce);
    }

    function buildFreshScript(src, attrs) {
        var fresh = document.createElement('script');
        if (src.src) { fresh.src = src.src; }
        if (src.async) {
            fresh.async = true;
        } else {
            fresh.async = false;
        }
        if (src.defer) { fresh.defer = true; }
        if (src.type) { fresh.type = src.type; }
        if (attrs.nonce) {
            fresh.setAttribute('nonce', attrs.nonce);
        }
        if (!src.src) {
            fresh.textContent = src.textContent || '';
        }
        return fresh;
    }

    function executeScripts(doc, swappedMain, trustedNonce) {
        var nonce = getCspNonce();
        var loaded = collectLoadedScriptKeys();

        var inlineMainScripts = swappedMain.querySelectorAll('script');
        for (var i = 0; i < inlineMainScripts.length; i++) {
            var orig = inlineMainScripts[i];
            if (!isTrustedScript(orig, trustedNonce)) {
                debugLog('script not re-executed (no trusted nonce)', orig.getAttribute('src') || 'inline');
                continue;
            }
            if (orig.src) {
                var key = scriptKey(orig);
                if (key && loaded[key]) {
                    orig.parentNode.removeChild(orig);
                    continue;
                }
                if (key) { loaded[key] = true; }
            }
            var fresh = buildFreshScript(orig, { nonce: nonce });
            orig.parentNode.replaceChild(fresh, orig);
        }

        var allRespScripts = doc.querySelectorAll('script[src]');
        for (var j = 0; j < allRespScripts.length; j++) {
            var respScript = allRespScripts[j];
            var rkey = scriptKey(respScript);
            if (!rkey || loaded[rkey]) { continue; }
            if (respScript.closest && respScript.closest('#main-content')) { continue; }
            if (!isTrustedScript(respScript, trustedNonce)) { continue; }
            loaded[rkey] = true;
            document.body.appendChild(buildFreshScript(respScript, { nonce: nonce }));
        }
    }

    function updateBreadcrumb(doc) {
        var newBreadcrumb = doc.querySelector('.breadcrumb-nav');
        var currentBreadcrumb = document.querySelector('.breadcrumb-nav');
        if (newBreadcrumb && currentBreadcrumb) {
            currentBreadcrumb.innerHTML = newBreadcrumb.innerHTML;
        } else if (newBreadcrumb && !currentBreadcrumb) {
            var sidebar = document.getElementById('adminSidebar');
            if (sidebar && sidebar.parentNode) {
                sidebar.parentNode.insertBefore(newBreadcrumb.cloneNode(true), sidebar.nextSibling);
            }
        } else if (!newBreadcrumb && currentBreadcrumb) {
            currentBreadcrumb.parentNode.removeChild(currentBreadcrumb);
        }
    }

    function closeOpenDialogs() {
        var dialogs = document.querySelectorAll('dialog[open]');
        for (var i = 0; i < dialogs.length; i++) {
            try {
                if (typeof dialogs[i].close === 'function') {
                    dialogs[i].close();
                } else {
                    dialogs[i].removeAttribute('open');
                }
            } catch (e) { }
        }
    }

    function applyResponseDocument(doc, targetPage, trustedNonce, beforeBootstrap) {
        var responseMain = doc.getElementById('main-content');
        var currentMain = document.getElementById('main-content');
        if (!responseMain || !currentMain) {
            return false;
        }

        closeOpenDialogs();

        var newTitle = doc.querySelector('title');
        if (newTitle && newTitle.textContent) {
            document.title = newTitle.textContent;
        }

        syncPageStylesheets(doc);

        currentMain.innerHTML = responseMain.innerHTML;
        currentMain.removeAttribute('aria-busy');

        updateBreadcrumb(doc);

        var page = targetPage || pageForUrl(window.location.href);
        if (page) {
            setActiveSidebarLink(page);
        }

        if (beforeBootstrap) beforeBootstrap();
        executeScripts(doc, currentMain, trustedNonce || '');

        if (window.GadnetSidebar && typeof window.GadnetSidebar.centerActiveLink === 'function') {
            requestAnimationFrame(window.GadnetSidebar.centerActiveLink);
        }

        scrollToPageSection(currentMain);

        try {
            window.dispatchEvent(new CustomEvent('admin:page-ready', {
                detail: { url: window.location.href, page: page }
            }));
        } catch (e) {
        }

        return true;
    }

    function scrollToPageSection(main) {
        var id;
        try { id = decodeURIComponent((window.location.hash || '').slice(1)); } catch (e) { id = ''; }
        var target = id && document.getElementById(id);
        if (!target || !main.contains(target) || !target.getClientRects().length) {
            window.scrollTo(0, 0);
            return;
        }
        target.scrollIntoView({ block: 'start' });
        if (!target.hasAttribute('tabindex')) target.setAttribute('tabindex', '-1');
        target.focus({ preventScroll: true });
    }

    function renderNavPlaceholder() {
        var main = document.getElementById('main-content');
        if (!main) { return; }
        main.setAttribute('aria-busy', 'true');
        var wrap = document.createElement('div');
        wrap.className = 'route-nav-placeholder';
        wrap.style.padding = '24px';
        wrap.style.maxWidth = '900px';
        var widths = ['40%', '90%', '75%', '85%'];
        for (var i = 0; i < widths.length; i++) {
            var bar = document.createElement('div');
            bar.className = 'skeleton';
            bar.style.height = (i === 0) ? '28px' : '16px';
            bar.style.width = widths[i];
            bar.style.margin = (i === 0) ? '0 0 24px 0' : '0 0 14px 0';
            wrap.appendChild(bar);
        }
        main.innerHTML = '';
        main.appendChild(wrap);
    }

    function fallbackToFullReload(url, reason) {
        debugLog('falling back to full reload:', reason, url);
        var i18n = window.GadnetI18n;
        if (window.Toast && typeof window.Toast.error === 'function'
                && i18n && typeof i18n.t === 'function'
                && reason === 'network') {
            try {
                window.Toast.error(i18n.t('router.navigationFailed'));
            } catch (toastErr) { }
        }
        window.location.href = url;
    }

    var PREFETCH_TTL_MS = 10000;
    var PREFETCH_MAX = 5;
    var prefetchCache = new Map();
    var navSeq = 0;

    function navigationFetchInit() {
        return {
            method: 'GET',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: {
                'Accept': 'text/html,application/xhtml+xml',
                'X-Requested-With': 'GadnetAdminRouter'
            }
        };
    }

    function processNavigationResponse(response) {
        if (!response.ok) {
            throw new Error('non-ok-status:' + response.status);
        }
        var responseUrlPath = pathFor(response.url);
        if (responseUrlPath && responseUrlPath.indexOf('/admin') !== 0) {
            throw new Error('redirect-out-of-admin');
        }
        var contentType = response.headers.get('Content-Type') || '';
        if (contentType.indexOf('text/html') === -1) {
            throw new Error('non-html-content-type:' + contentType);
        }
        var cspNonce = extractCspNonce(response.headers.get('Content-Security-Policy') || '');
        return response.text().then(function (text) {
            return { text: text, finalUrl: response.url, cspNonce: cspNonce };
        });
    }

    var preloadedScriptKeys = {};

    function preloadRouteScripts(html) {
        if (!html || typeof DOMParser === 'undefined') { return; }
        try {
            var doc = new DOMParser().parseFromString(html, 'text/html');
            var scripts = doc.querySelectorAll('script[src]');
            if (!scripts.length) { return; }
            var loaded = collectLoadedScriptKeys();
            var nonce = getCspNonce();
            for (var i = 0; i < scripts.length; i++) {
                var key = scriptKey(scripts[i]);
                if (!key || loaded[key] || preloadedScriptKeys[key]) { continue; }
                preloadedScriptKeys[key] = true;
                var link = document.createElement('link');
                link.rel = 'prefetch';
                link.href = scripts[i].getAttribute('src');
                if (nonce) { link.nonce = nonce; }
                document.head.appendChild(link);
            }
        } catch (e) {
            debugLog('script preload skipped', e);
        }
    }

    function prefetchNavigation(url) {
        var existing = prefetchCache.get(url);
        if (existing) {
            if (Date.now() - existing.ts < PREFETCH_TTL_MS) { return; }
            prefetchCache.delete(url);
        }
        if (prefetchCache.size >= PREFETCH_MAX) {
            var oldest = prefetchCache.keys().next().value;
            prefetchCache.delete(oldest);
        }
        var promise = fetch(url, navigationFetchInit())
            .then(processNavigationResponse)
            .then(function (result) {
                preloadRouteScripts(result && result.text);
                return result;
            });
        promise.catch(function () {
            if (prefetchCache.get(url)?.promise === promise) prefetchCache.delete(url);
        });
        prefetchCache.set(url, { ts: Date.now(), promise: promise });
        debugLog('prefetched', url);
    }

    function isHubPath(href) {
        var path = pathFor(href);
        return path === '/admin' || path === '/admin/';
    }

    function shouldPrefetch(anchor) {
        if (!anchor || !anchor.href) { return false; }
        if (anchor.target) { return false; }
        if (anchor.hasAttribute('download')) { return false; }
        if (anchor.hasAttribute('data-router-skip')) { return false; }
        if (anchor.getAttribute('rel') === 'external') { return false; }
        if (anchor.origin !== window.location.origin) { return false; }
        if (anchor.href === window.location.href) { return false; }
        var path = pathFor(anchor.href);
        if (!path || path.indexOf('/admin') !== 0) { return false; }
        if (hasDownloadableExtension(anchor.href)) { return false; }
        return true;
    }

    function onHoverIntent(event) {
        var target = event.target;
        if (!target || target.nodeType !== 1) { return; }
        var anchor = target.closest ? target.closest('a') : null;
        if (!anchor || !shouldPrefetch(anchor)) { return; }
        if (!isHubPath(anchor.href) && !readRouteHtmlStale(anchor.href)) prefetchNavigation(anchor.href);
        prefetchRouteData(anchor.href, false);
    }

    var routeDataWarmed = {};
    var routeDataHoverLast = {};
    var DATA_PREFETCH_HOVER_THROTTLE_MS = 1000;

    function dataPrefetchEnabled() {
        var cfg = window.GADNET_UI_PERF;
        if (cfg && cfg.dataPrefetchEnabled === false) { return false; }
        return !!(window.APIClient && window.InstantCache &&
            window.GadnetDataPrefetchManifest);
    }

    function prefetchRouteData(url, idleOnce) {
        if (!dataPrefetchEnabled() || document.hidden) { return; }
        var path = pathFor(url);
        if (!path || path === pathFor(window.location.href)) { return; }
        var entries = window.GadnetDataPrefetchManifest[path];
        if (!entries || !entries.length) { return; }
        var tab = window.GadnetDataPrefetchTab?.(new URL(url, window.location.href)) || '';
        entries = entries.filter(function (entry) { return !entry.tabs || entry.tabs.includes(tab); });
        if (!entries.length) { return; }
        var key = tab ? path + '#' + tab : path;
        if (idleOnce) {
            if (routeDataWarmed[key]) { return; }
        } else {
            var now = Date.now();
            if (routeDataHoverLast[key] &&
                (now - routeDataHoverLast[key]) < DATA_PREFETCH_HOVER_THROTTLE_MS) {
                return;
            }
            routeDataHoverLast[key] = now;
        }
        routeDataWarmed[key] = true;
        for (var i = 0; i < entries.length; i++) {
            var entry = entries[i];
            try {
                window.APIClient.get(entry.path, {
                    silentError: true,
                    absolute: entry.absolute === true,
                    swrKey: entry.swrKey,
                    swrStorage: entry.storage
                }).catch(function () { });
            } catch (e) {
                debugLog('data prefetch skipped', path, e && e.message);
            }
        }
        debugLog('data-prefetched', path, entries.length, 'endpoints');
    }

    var ROUTE_HTML_DEFAULT_TTL_SEC = 300;
    var ROUTE_HTML_STALE_TTL_SEC = 86400;
    var ROUTE_HTML_MAX_BYTES = 400 * 1024;
    var IDLE_WARM_SPACING_MS = 300;

    function idleWarmSpacingMs() {
        return uiPerfNumber('idleWarmSpacingMs', IDLE_WARM_SPACING_MS);
    }

    function uiPerfNumber(name, fallback) {
        var cfg = window.GADNET_UI_PERF;
        if (cfg && typeof cfg[name] === 'number' && cfg[name] > 0) {
            return cfg[name];
        }
        return fallback;
    }

    // global backend (structural PII must not persist to localStorage).
    var SESSION_ONLY_SHELL_PATHS = { '/admin/recovery': true };

    function routeHtmlStorage(url) {
        if (SESSION_ONLY_SHELL_PATHS[pathFor(url)]) { return 'session'; }
        var cfg = window.GADNET_UI_PERF;
        if (cfg && cfg.routeHtmlStorage === 'session') { return 'session'; }
        return 'local';
    }

    function getAssetVersion() {
        var el = document.querySelector('link[rel="stylesheet"][href*="?v="], script[src*="?v="]');
        var attr = el ? (el.getAttribute('href') || el.getAttribute('src') || '') : '';
        var match = attr.match(/[?&]v=([^&]+)/);
        return match ? match[1] : '0';
    }

    function shellLocation(url) {
        return pathFor(url) + new URL(url, window.location.origin).search;
    }

    function routeHtmlKey(url) {
        return 'route-html:' + getAssetVersion() + ':' + shellLocation(url);
    }

    function readRouteHtml(url) {
        if (!window.InstantCache) { return null; }
        var cached = window.InstantCache.read(routeHtmlKey(url), {
            storage: routeHtmlStorage(url),
            maxAgeSeconds: uiPerfNumber('routeHtmlTtlSec', ROUTE_HTML_DEFAULT_TTL_SEC)
        });
        return (cached && typeof cached.text === 'string') ? cached : null;
    }

    function readRouteHtmlStale(url) {
        if (!window.InstantCache) { return null; }
        var cached = window.InstantCache.read(routeHtmlKey(url), {
            storage: routeHtmlStorage(url),
            maxAgeSeconds: uiPerfNumber('routeHtmlStaleTtlSec', ROUTE_HTML_STALE_TTL_SEC)
        });
        return (cached && typeof cached.text === 'string') ? cached : null;
    }

    function storeRouteHtml(url, payload) {
        if (!window.InstantCache || !payload || typeof payload.text !== 'string') { return; }
        if (payload.text.length > ROUTE_HTML_MAX_BYTES) { return; }
        if (shellLocation(payload.finalUrl || url) !== shellLocation(url)) { return; }
        window.InstantCache.store(
            routeHtmlKey(url),
            { text: payload.text, finalUrl: payload.finalUrl, cspNonce: payload.cspNonce || '' },
            { storage: routeHtmlStorage(url) }
        );
    }

    function getCookieValue(name) {
        var parts = ('; ' + document.cookie).split('; ' + name + '=');
        if (parts.length < 2) { return ''; }
        return decodeURIComponent(parts.pop().split(';')[0]);
    }

    function patchCsrfInput() {
        var input = document.getElementById('csrf-token');
        if (!input) { return; }
        var value = getCookieValue('__Host-csrf_token');
        if (value) { input.value = value; }
    }

    var idleWarmPending = false;
    var idleWarmActive = false;
    var idleWarmAborted = false;
    var idleWarmHandle = null;
    var idleWarmHandleIsIdle = false;
    function dataBulkWarmEnabled() {
        var cfg = window.GADNET_UI_PERF;
        return !(cfg && cfg.dataBulkWarmEnabled === false);
    }

    function abortIdleWarm() {
        if (idleWarmActive) { idleWarmAborted = true; }
        if (idleWarmPending && idleWarmHandle !== null) {
            try {
                if (idleWarmHandleIsIdle) {
                    if (typeof window.cancelIdleCallback === 'function') {
                        window.cancelIdleCallback(idleWarmHandle);
                    }
                } else {
                    clearTimeout(idleWarmHandle);
                }
            } catch (e) { }
            idleWarmHandle = null;
            idleWarmPending = false;
        }
    }

    function warmSidebarRoutes() {
        if (idleWarmActive || !window.InstantCache) { return; }
        var sidebar = document.getElementById('adminSidebar');
        if (!sidebar) { return; }
        var links = sidebar.querySelectorAll('a');
        var queue = [];
        var dataQueue = [];
        for (var i = 0; i < links.length; i++) {
            var anchor = links[i];
            if (!shouldPrefetch(anchor)) { continue; }
            var path = pathFor(anchor.href);
            var tab = window.GadnetDataPrefetchTab?.(new URL(anchor.href, window.location.href));
            if (dataBulkWarmEnabled() && !routeDataWarmed[tab ? path + '#' + tab : path]) {
                dataQueue.push(anchor.href);
            }
            if (isHubPath(anchor.href) || readRouteHtmlStale(anchor.href)) { continue; }
            queue.push(anchor.href);
        }
        if (!queue.length && !dataQueue.length) { return; }
        idleWarmActive = true;
        idleWarmAborted = false;
        var index = 0;
        var dataIndex = 0;
        function next() {
            if (idleWarmAborted) {
                idleWarmAborted = false;
                idleWarmActive = false;
                debugLog('idle-warm yielded to navigation');
                return;
            }
            if (index < queue.length) {
                var href = queue[index++];
                fetch(href, navigationFetchInit())
                    .then(processNavigationResponse)
                    .then(function (payload) { storeRouteHtml(href, payload); })
                    .catch(function () { })
                    .then(function () { setTimeout(next, idleWarmSpacingMs()); });
                return;
            }
            if (dataIndex < dataQueue.length) {
                prefetchRouteData(dataQueue[dataIndex++], true);
                setTimeout(next, idleWarmSpacingMs());
                return;
            }
            idleWarmActive = false;
        }
        next();
        debugLog('idle-warming', queue.length, 'routes,', dataQueue.length, 'data routes');
    }

    function scheduleIdleWarm() {
        if (idleWarmPending || idleWarmActive) { return; }
        idleWarmPending = true;
        var run = function () {
            idleWarmHandle = null;
            idleWarmPending = false;
            var scheduledNav = navSeq;
            bulkWarmShells().then(function () {
                if (scheduledNav === navSeq) warmSidebarRoutes();
            });
        };
        if (typeof window.requestIdleCallback === 'function') {
            idleWarmHandle = window.requestIdleCallback(run, { timeout: 5000 });
            idleWarmHandleIsIdle = true;
        } else {
            idleWarmHandle = setTimeout(run, 2000);
            idleWarmHandleIsIdle = false;
        }
    }

    var shellBulkWarmPromise = null;

    function shellBulkWarmEnabled() {
        if (!window.InstantCache) { return false; }
        var cfg = window.GADNET_UI_PERF;
        return !(cfg && cfg.shellBulkWarmEnabled === false);
    }

    function bulkWarmShells() {
        if (!shellBulkWarmEnabled()) {
            return Promise.resolve();
        }
        if (shellBulkWarmPromise) return shellBulkWarmPromise;
        shellBulkWarmPromise = fetch('/admin/api/shells', navigationFetchInit())
            .then(function (resp) {
                if (!resp.ok) { throw new Error('bulk-shells:' + resp.status); }
                var ct = resp.headers.get('Content-Type') || '';
                if (ct.indexOf('application/json') === -1) {
                    throw new Error('bulk-shells-non-json');
                }
                return resp.json();
            })
            .then(function (data) {
                var shells = data && data.shells;
                if (!shells) { return; }
                var count = 0;
                for (var path in shells) {
                    if (!Object.prototype.hasOwnProperty.call(shells, path)) {
                        continue;
                    }
                    var text = shells[path];
                    if (typeof text === 'string' && text) {
                        storeRouteHtml(path, { text: text, finalUrl: path });
                        count += 1;
                    }
                }
                debugLog('bulk-warmed', count, 'shells');
            })
            .catch(function (err) {
                debugLog('bulk shell warm failed', err && err.message);
            });
        return shellBulkWarmPromise;
    }

    function pruneStaleShellCache() {
        try {
            var store = window.localStorage;
            if (!store) { return; }
            var ver = getAssetVersion();
            var prefix = 'instant:route-html:';
            var toRemove = [];
            for (var i = 0; i < store.length; i++) {
                var k = store.key(i);
                if (!k || k.indexOf(prefix) !== 0) { continue; }
                var rest = k.slice(prefix.length);
                var sep = rest.indexOf(':');
                var keyVer = sep >= 0 ? rest.slice(0, sep) : '';
                if (keyVer !== ver) { toRemove.push(k); }
            }
            for (var j = 0; j < toRemove.length; j++) {
                try { store.removeItem(toRemove[j]); } catch (e) { }
            }
            if (toRemove.length) {
                debugLog('pruned', toRemove.length, 'stale shell keys');
            }
        } catch (e) { }
    }

    function navigate(url, options) {
        options = options || {};
        var pushState = options.pushState !== false;
        var targetPage = pageForUrl(url);
        function destination(finalUrl) {
            var requested = new URL(url, window.location.origin);
            var resolved = new URL(finalUrl || url, window.location.origin);
            if (resolved.origin === requested.origin &&
                resolved.pathname === requested.pathname &&
                resolved.search === requested.search) resolved.hash = requested.hash;
            return resolved.toString();
        }
        function commitDestination(finalUrl) {
            if (!pushState) return;
            var final = destination(finalUrl);
            try {
                history.pushState({ source: STATE_SIGNATURE, url: final }, '', final);
            } catch (e) { debugLog('pushState failed:', e); }
        }

        navSeq += 1;
        var myNav = navSeq;

        abortIdleWarm();

        if (inFlightController) {
            try { inFlightController.abort(); } catch (e) { }
        }
        inFlightController = (typeof AbortController !== 'undefined')
            ? new AbortController()
            : null;
        var navigationController = inFlightController;

        if (typeof window.__disposeActivePages === 'function') {
            try { window.__disposeActivePages(); } catch (e) { }
        }

        if (targetPage) {
            setActiveSidebarLink(targetPage);
        }

        progressStart();

        function liveFetch() {
            var fetchInit = navigationFetchInit();
            if (navigationController) {
                fetchInit.signal = navigationController.signal;
            }
            return fetch(url, fetchInit).then(processNavigationResponse);
        }

        var prefetched = prefetchCache.get(url);
        prefetchCache.delete(url);
        var prefetchedFresh = prefetched && (Date.now() - prefetched.ts) < PREFETCH_TTL_MS;

        // Shell-cache short-circuit: replay the cached HTML instantly, then
        var cachedShell = readRouteHtmlStale(url);
        if (cachedShell) {
            var cachedDoc = new DOMParser().parseFromString(cachedShell.text, 'text/html');
            if (applyResponseDocument(cachedDoc, targetPage, cachedShell.cspNonce, function () {
                commitDestination(cachedShell.finalUrl);
            })) {
                patchCsrfInput();
                debugLog('navigated from shell cache', url);
                progressDone();
                if (!readRouteHtml(url)) {
                    var revalidation = prefetchedFresh ? prefetched.promise : liveFetch();
                    revalidation
                        .then(function (payload) {
                            if (myNav === navSeq) storeRouteHtml(url, payload);
                        })
                        .catch(function (err) {
                            if (myNav === navSeq && err && err.message === 'redirect-out-of-admin') {
                                fallbackToFullReload(url, 'session-expired-on-revalidate');
                            }
                        });
                }
                return;
            }
        }

        var payloadPromise;
        if (prefetchedFresh) {
            var prefetchSettled = false;
            var placeholderDelay = uiPerfNumber('navPrefetchPlaceholderMs', 150);
            var placeholderTimer = setTimeout(function () {
                if (!prefetchSettled && myNav === navSeq) {
                    renderNavPlaceholder();
                }
            }, placeholderDelay);
            payloadPromise = prefetched.promise
                .then(function (payload) {
                    prefetchSettled = true;
                    clearTimeout(placeholderTimer);
                    return payload;
                })
                .catch(function (prefetchErr) {
                    prefetchSettled = true;
                    clearTimeout(placeholderTimer);
                    if (myNav !== navSeq) return;
                    debugLog('prefetch consume failed, refetching live:', prefetchErr);
                    renderNavPlaceholder();
                    return liveFetch();
                });
        } else {
            renderNavPlaceholder();
            payloadPromise = liveFetch();
        }

        payloadPromise
            .then(function (payload) {
                if (myNav !== navSeq) { return; }

                storeRouteHtml(url, payload);

                var doc = new DOMParser().parseFromString(payload.text, 'text/html');
                var ok = applyResponseDocument(doc, targetPage, payload.cspNonce, function () {
                    commitDestination(payload.finalUrl);
                });
                if (!ok) {
                    throw new Error('missing-main-content');
                }

                var finalUrl = destination(payload.finalUrl);

                debugLog('navigated to', finalUrl);
                progressDone();
            })
            .catch(function (err) {
                if (myNav !== navSeq) return;
                progressDone();
                if (err && err.name === 'AbortError') {
                    debugLog('navigation aborted (newer click in flight)');
                    return;
                }
                fallbackToFullReload(url, 'network');
            });
    }

    function onDocumentClick(event) {
        var target = event.target;
        if (!target) { return; }
        var anchor = target.closest ? target.closest('a') : null;
        if (!anchor && target.nodeType === 1) {
            var node = target;
            while (node && node !== document.body) {
                if (node.tagName === 'A') { anchor = node; break; }
                node = node.parentNode;
            }
        }
        if (!anchor) { return; }
        if (!shouldHandleClick(event, anchor)) { return; }

        var sameUrl = anchor.href === window.location.href;
        event.preventDefault();
        navigate(anchor.href, { pushState: !sameUrl });
    }

    function onPopState(event) {
        if (!event.state || event.state.source !== STATE_SIGNATURE) {
            var path = pathFor(window.location.href);
            if (path.indexOf('/admin') === 0 && pageForUrl(window.location.href)) {
                navigate(window.location.href, { pushState: false });
            } else {
                window.location.reload();
            }
            return;
        }
        navigate(event.state.url || window.location.href, { pushState: false });
    }

    var hiddenSinceTs = 0;

    function onVisibilityWake() {
        if (document.hidden) {
            hiddenSinceTs = Date.now();
            return;
        }
        var hiddenForMs = hiddenSinceTs ? (Date.now() - hiddenSinceTs) : 0;
        hiddenSinceTs = 0;
        var thresholdSec = uiPerfNumber('wakePrewarmHiddenSec', 240);
        if (hiddenForMs < thresholdSec * 1000) { return; }
        if (window.APIClient && typeof window.APIClient.post === 'function') {
            try {
                window.APIClient.post('/prewarm', null, { silentError: true })
                    .catch(function () { });
            } catch (e) {
                debugLog('wake prewarm skipped', e && e.message);
            }
        }
        routeDataWarmed = {};
        scheduleIdleWarm();
        debugLog('wake-on-focus prewarm after', Math.round(hiddenForMs / 1000), 's hidden');
    }

    function init() {
        if (window.__gadnetAdminRouterBooted) { return; }
        window.__gadnetAdminRouterBooted = true;

        try {
            history.replaceState(
                { source: STATE_SIGNATURE, url: window.location.href },
                '',
                window.location.href
            );
        } catch (e) { }

        document.addEventListener('click', onDocumentClick);
        window.addEventListener('popstate', onPopState);
        document.addEventListener('mouseover', onHoverIntent);
        document.addEventListener('touchstart', onHoverIntent, { passive: true });
        document.addEventListener('focusin', onHoverIntent);
        document.addEventListener('visibilitychange', onVisibilityWake);
        window.addEventListener('admin:page-ready', scheduleIdleWarm);
        pruneStaleShellCache();
        scheduleIdleWarm();
        debugLog('booted on', window.location.href);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
