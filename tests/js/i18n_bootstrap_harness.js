'use strict';

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const I18N_SRC = fs.readFileSync(path.resolve(root, 'router/api/static/js/i18n.js'), 'utf8');
const BOOT_SRC = fs.readFileSync(path.resolve(root, 'router/api/static/js/core/page-bootstrap.js'), 'utf8');
const PL_JSON = fs.readFileSync(path.resolve(root, 'router/api/static/data/i18n/pl/messages.json'), 'utf8');

function makeEventHub(extra) {
    const listeners = {};
    return Object.assign({
        addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); },
        removeEventListener(type, fn) {
            if (listeners[type]) { listeners[type] = listeners[type].filter((f) => f !== fn); }
        },
        dispatchEvent(ev) {
            (listeners[ev.type] || []).slice().forEach((fn) => fn(ev));
            return true;
        },
        _count(type) { return (listeners[type] || []).length; },
    }, extra || {});
}

function boot(lang, opts) {
    const options = opts || {};
    const fetched = [];
    const win = makeEventHub();
    const documentElement = { lang };
    const doc = makeEventHub({ documentElement, readyState: 'complete' });
    const storage = {};
    const sandbox = {
        console,
        setTimeout,
        clearTimeout,
        setInterval,
        clearInterval,
        Promise,
        Intl,
        Date,
        Math,
        JSON,
        Object,
        Array,
        String,
        Number,
        RegExp,
        Error,
        Map,
        Set,
        AbortController,
        CustomEvent: function CustomEvent(type, init) { this.type = type; this.detail = init && init.detail; },
        localStorage: options.brokenStorage
            ? { getItem() { throw new Error('storage disabled'); }, setItem() { throw new Error('storage disabled'); } }
            : { getItem: (k) => (k in storage ? storage[k] : null), setItem: (k, v) => { storage[k] = String(v); }, removeItem: (k) => { delete storage[k]; } },
        navigator: { language: 'en-US' },
        location: { hostname: 'admin.gadnet', href: 'https://admin.gadnet/admin/' },
        document: doc,
        fetch: async (url) => {
            fetched.push(String(url));
            if (options.fetchFails) {
                return { ok: false, status: 404, json: async () => ({}) };
            }
            return { ok: true, status: 200, json: async () => JSON.parse(PL_JSON) };
        },
    };
    Object.assign(sandbox, win);
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    sandbox.self = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(I18N_SRC, sandbox, { filename: 'i18n.js' });
    if (options.withBootstrap) {
        vm.runInContext(BOOT_SRC, sandbox, { filename: 'page-bootstrap.js' });
    }
    return { sandbox, fetched, win: sandbox, doc, storage };
}

const cases = {};
const run = async (name, fn) => {
    try {
        cases[name] = await fn();
    } catch (err) {
        cases[name] = { error: String((err && err.stack) || err) };
    }
};

(async () => {
    await run('polish_document_fetches_the_catalogue_and_translates', async () => {
        const { sandbox, fetched } = boot('pl');
        const readyIsPromise = !!(sandbox.i18nReady && typeof sandbox.i18nReady.then === 'function');
        const before = sandbox.t('overview.safe');
        await sandbox.i18nReady;
        return {
            readyIsPromise,
            fetched,
            locale: sandbox.getLocale(),
            before,
            after: sandbox.t('overview.safe'),
            moved: sandbox.t('bento.reorder.moved', { title: 'Stan routera', position: 2, total: 11 }),
            verdict: sandbox.t('verdict.safe'),
            missingKeyKeepsEnglishDefault: sandbox.t('nextAction.empty'),
        };
    });

    await run('english_document_does_not_fetch', async () => {
        const { sandbox, fetched } = boot('en');
        await sandbox.i18nReady;
        return { fetched, locale: sandbox.getLocale(), text: sandbox.t('overview.safe') };
    });

    await run('failed_fetch_keeps_english_defaults_not_raw_keys', async () => {
        const { sandbox, fetched } = boot('pl', { fetchFails: true });
        await sandbox.i18nReady;
        return { fetched, text: sandbox.t('overview.safe'), locale: sandbox.getLocale() };
    });

    await run('broken_local_storage_still_loads_the_catalogue', async () => {
        const { sandbox, fetched } = boot('pl', { brokenStorage: true });
        await sandbox.i18nReady;
        return { fetched, text: sandbox.t('overview.safe') };
    });

    await run('page_bootstrap_waits_for_the_catalogue', async () => {
        const { sandbox, win } = boot('pl', { withBootstrap: true });
        let release;
        sandbox.i18nReady = new Promise((resolve) => { release = resolve; });
        const calls = [];
        sandbox.registerPageBootstrap('demo', function () {
            calls.push(sandbox.t('overview.safe'));
        });
        const calledBeforeRelease = calls.length;
        await new Promise((r) => setTimeout(r, 0));
        const calledBeforeReleaseAfterTick = calls.length;
        release();
        await new Promise((r) => setTimeout(r, 0));
        const calledAfterRelease = calls.length;
        win.dispatchEvent({ type: 'admin:page-ready', detail: { page: 'demo' } });
        const calledAfterRevisit = calls.length;
        return { calledBeforeRelease, calledBeforeReleaseAfterTick, calledAfterRelease, calledAfterRevisit, firstText: calls[0] };
    });

    await run('page_bootstrap_cap_releases_a_stuck_catalogue', async () => {
        const { sandbox } = boot('pl', { withBootstrap: true });
        sandbox.i18nReady = new Promise(() => {});
        const started = Date.now();
        let ranAt = null;
        sandbox.registerPageBootstrap('stuck', function () { ranAt = Date.now(); });
        await new Promise((r) => setTimeout(r, 1900));
        return { ran: ranAt !== null, waitedMs: ranAt === null ? null : ranAt - started };
    });

    await run('leave_before_release_cancels_the_pending_bootstrap', async () => {
        const { sandbox, win } = boot('pl', { withBootstrap: true });
        let release;
        sandbox.i18nReady = new Promise((resolve) => { release = resolve; });
        let calls = 0;
        sandbox.registerPageBootstrap('gone', function () { calls++; });
        win.dispatchEvent({ type: 'admin:page-ready', detail: { page: 'somewhere-else' } });
        release();
        await new Promise((r) => setTimeout(r, 0));
        return { calls };
    });

    emit({ cases });
})();
