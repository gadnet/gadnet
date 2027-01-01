'use strict';
const fs = require('fs');
const path = require('path');

const SRC_PATH = process.argv[2]
    || path.resolve(__dirname, '..', '..', 'router/api', 'static', 'js', 'admin-settings-page.js');
const SRC = fs.readFileSync(SRC_PATH, 'utf8');

let pass = 0;
let fail = 0;
function ok(cond, msg) {
    if (cond) { pass++; } else { fail++; console.error('FAIL:', msg); }
}
function contains(haystack, needle, msg) {
    ok(String(haystack).indexOf(needle) !== -1,
        `${msg} (got: ${JSON.stringify(String(haystack).slice(0, 160))})`);
}

function makeEl(tag) {
    const el = {
        tagName: tag,
        children: [],
        _own: '',
        className: '',
        dataset: {},
        attrs: {},
        _listeners: {},
        classList: {
            _set: new Set(),
            add(n) { this._set.add(n); },
            remove(n) { this._set.delete(n); },
            contains(n) { return this._set.has(n); },
            toggle(n, force) {
                const on = force === undefined ? !this._set.has(n) : !!force;
                if (on) { this._set.add(n); } else { this._set.delete(n); }
                return on;
            },
        },
        value: '',
        open: false,
        contains(node) { return this === node || this.children.some(child => child.contains(node)); },
        appendChild(child) {
            if (child && child.tagName === '#fragment') {
                this.children.push(...child.children);
                child.children = [];
                return child;
            }
            this.children.push(child);
            return child;
        },
        append(...nodes) { nodes.forEach((n) => this.appendChild(n)); },
        setAttribute(k, v) { this.attrs[k] = v; },
        removeAttribute(k) { delete this.attrs[k]; },
        addEventListener(type, fn) {
            (this._listeners[type] = this._listeners[type] || []).push(fn);
        },
        _fire(type) {
            return Promise.all((this._listeners[type] || []).map((fn) => fn({ type })));
        },
        querySelector(sel) {
            const m = /^\[data-field="([^"]+)"\]$/.exec(sel);
            if (!m) return null;
            const walk = (node) => {
                for (const c of node.children) {
                    if (c.attrs['data-field'] === m[1]) return c;
                    const found = walk(c);
                    if (found) return found;
                }
                return null;
            };
            return walk(this);
        },
    };
    Object.defineProperty(el, 'textContent', {
        get() { return el._own + el.children.map((c) => c.textContent).join(''); },
        set(v) { el._own = String(v); el.children = []; },
    });
    return el;
}

let dom = {};

function buildDom() {
    const ids = [
        'settings-sections-host',
        'settings-system-updates', 'updates-server-line', 'updates-pending-body',
        'updates-install-btn', 'updates-check-btn', 'updates-error',
        'updates-connect-btn', 'updates-enrollment-status',
        'updates-access-code-field', 'updates-access-code',
        'updates-rollback-btn', 'updates-rollback-info',
        'updates-versions', 'updates-channel-line', 'updates-severity-row',
        'updates-cve-count', 'updates-cve-search', 'updates-cve-severity',
        'updates-cve-shown', 'updates-cve-list', 'updates-unmatchable',
        'updates-sbom-details', 'updates-sbom-count', 'updates-sbom-line',
        'updates-sbom-search', 'updates-sbom-filter', 'updates-sbom-shown',
        'updates-sbom-groups', 'updates-inventory-warning', 'updates-keys-line',
        'updates-compare-details', 'updates-compare-title', 'updates-compare-chips',
        'updates-compare-meta', 'updates-compare-search', 'updates-compare-vulns',
        'updates-compare-components', 'updates-packages-body',
        'updates-accepted-details', 'updates-accepted-count', 'updates-accepted-list',
    ];
    const next = {};
    ids.forEach((id) => { next[id] = makeEl('div'); });
    next.settingsUpdatesTab = makeEl('button');
    next.settingsUpdatesTab.dataset.settingsTab = 'updates';
    next.settingsUpdatesPanel = makeEl('section');
    next.settingsUpdatesPanel.id = 'settings-tab-updates';
    next['settings-system-updates'].append(
        ...ids.filter((id) => id.startsWith('updates-')).map((id) => next[id]),
    );
    ['backend', 'frontend', 'alpine', 'kernel'].forEach((field) => {
        const dd = makeEl('dd');
        dd.setAttribute('data-field', field);
        next['updates-versions'].appendChild(dd);
    });
    next['updates-pending-body']._own = 'Checking…';
    next['updates-server-line']._own = 'Contacting the update server…';
    dom = next;
}

const doc = {
    getElementById(id) {
        return Object.prototype.hasOwnProperty.call(dom, id) ? dom[id] : null;
    },
    createElement(tag) { return makeEl(tag); },
    createDocumentFragment() { return makeEl('#fragment'); },
    createTextNode(text) { const n = makeEl('#text'); n.textContent = text; return n; },
    querySelectorAll(selector) {
        if (selector === '.settings-tab-nav [data-settings-tab]') return [dom.settingsUpdatesTab];
        if (selector === '.settings-tab-panel') return [dom.settingsUpdatesPanel];
        return [];
    },
    addEventListener() {},
    readyState: 'complete',
};

let capturedInit = null;
const win = {
    location: { hash: "" },
    addEventListener() {},
    removeEventListener() {},
    registerPageBootstrap(key, init) { if (key === 'settings') capturedInit = init; },
    requestAnimationFrame(callback) { return setTimeout(callback, 0); },
};

function fakeSetInterval() { return 1; }
function fakeClearInterval() {}

new Function('window', 'document', 'console', 'setTimeout', 'clearTimeout',
    'setInterval', 'clearInterval', SRC)(
    win, doc, { info() {}, warn() {}, error() {}, log() {} },
    (fn) => setTimeout(fn, 0), (id) => clearTimeout(id),
    fakeSetInterval, fakeClearInterval);

ok(typeof capturedInit === 'function', 'settings page registered its bootstrap');

function installClient(handlers) {
    win.APIClient = {
        get(p) {
            const h = handlers[p];
            if (h === undefined) return Promise.reject(new Error('HTTP 404'));
            return Promise.resolve(typeof h === 'function' ? h() : h);
        },
        post(p) {
            const h = handlers['POST ' + p];
            if (h === undefined) return Promise.reject(new Error('HTTP 404'));
            return Promise.resolve(typeof h === 'function' ? h() : h);
        },
    };
}

function drain(rounds) {
    let p = Promise.resolve();
    for (let i = 0; i < (rounds || 16); i++) {
        p = p.then(() => new Promise((r) => setTimeout(r, 0)));
    }
    return p;
}

function baseStatus(extra) {
    return Object.assign({
        enabled: true,
        channel: 'stable',
        manifest_url: 'https://updates.example/manifest.json',
        phase: 'idle',
        phase_label: 'Idle',
        in_flight: false,
        needs_attention: false,
        versions: { backend: '2.0.0', frontend: '2.0.0', alpine: '3.24', kernel: '6.18' },
        pending: null,
        auto_security: true,
        auto_feature: false,
        auto_reboot: false,
        window_start: '03:00',
        window_end: '05:00',
        last_check_at: null,
        last_check_error: null,
        last_success_at: null,
        last_error: null,
        reboot_required: false,
    }, extra || {});
}

async function scenario(handlers) {
    buildDom();
    installClient(handlers);
    await capturedInit();
    await drain();
    return {
        server: dom['updates-server-line'],
        body: dom['updates-pending-body'],
        channel: dom['updates-channel-line'],
    };
}

(async function run() {
    let resolveComparison;
    const pendingComparison = new Promise((resolve) => { resolveComparison = resolve; });
    await scenario({
        '/updates/status': baseStatus({ enrollment: { status: 'approved' } }),
        '/updates/compare': pendingComparison,
    });
    const installed = dom['updates-versions'];
    ok(installed.querySelector('[data-field="backend"]').textContent === '2.0.0',
        'installed versions render while comparison is still pending');
    contains(dom['updates-channel-line'].textContent, 'stable',
        'the channel renders while comparison is still pending');
    ok(dom['updates-connect-btn'].classList.contains('hidden'), 'approved routers hide Connect');
    ok(dom['updates-access-code-field'].classList.contains('hidden'), 'approved routers hide the access code');
    ok(!dom['updates-check-btn'].classList.contains('hidden'), 'Check now remains visible');
    contains(dom['updates-enrollment-status'].textContent, 'Registered with', 'registration remains visible');
    resolveComparison(null);
    await drain();

    await scenario({
        '/updates/status': baseStatus({
            rollback_available: true, rollback_version: '1.9.0',
            enrollment: { status: 'disconnected' },
        }),
    });
    ok(!dom['updates-connect-btn'].classList.contains('hidden'), 'unregistered routers can Connect');
    ok(!dom['updates-access-code-field'].classList.contains('hidden'), 'unregistered routers can type a code');
    ok(!dom['updates-rollback-btn'].classList.contains('hidden'), 'local rollback is visible after a committed update');
    ok(dom['updates-rollback-btn'].dataset.version === '1.9.0', 'rollback button names the local predecessor');
    contains(dom['updates-rollback-info'].textContent, 'without internet', 'rollback explains offline availability');
    await scenario({ '/updates/status': baseStatus({ rollback_available: false }) });
    ok(dom['updates-rollback-btn'].classList.contains('hidden'), 'rollback is hidden without a local copy');
    await scenario({ '/updates/status': baseStatus({ rollback_available: true, rollback_version: '1.9.0', in_flight: true }) });
    ok(dom['updates-rollback-btn'].classList.contains('hidden'), 'rollback is hidden while an update is running');

    let s = await scenario({
        '/updates/status': () => { throw new Error('HTTP 503'); },
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
    });
    ok(s.server.dataset.state === 'unknown', '1: unreadable status -> unknown server state');
    contains(s.server.textContent, 'Could not read update status',
        '1: says the router did not answer');
    ok(s.body.textContent.indexOf('Checking') === -1,
        '1: the Checking placeholder is replaced');
    contains(s.body.textContent, 'Status unknown', '1: pending body states it is unknown');

    s = await scenario({
        '/updates/status': baseStatus({
            last_check_at: '2026-09-02T10:00:00+00:00',
            last_check_error: 'connect timeout to updates.example',
            last_success_at: '2026-08-28T03:00:00+00:00',
        }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
    });
    ok(s.server.dataset.state === 'down', '2: recorded check error -> down');
    contains(s.server.textContent, 'not responding', '2: names the failure');
    contains(s.server.textContent, 'connect timeout', '2: quotes the recorded error');
    contains(s.server.textContent, 'Last successful check', '2: dates the last good answer');
    ok(s.body.textContent.indexOf('up to date') === -1,
        '2: never claims up-to-date after a failed check');
    contains(s.body.textContent, 'Unknown', '2: pending state is explicitly unknown');

    s = await scenario({
        '/updates/status': baseStatus(),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
    });
    ok(s.server.dataset.state === 'unknown', '3: no check on record -> unknown');
    contains(s.server.textContent, 'has not been contacted yet', '3: says so plainly');
    ok(s.body.textContent.indexOf('up to date') === -1,
        '3: no up-to-date claim without a check');
    contains(s.channel.textContent, 'never',
        '3: channel line reports the last SUCCESSFUL check');

    s = await scenario({
        '/updates/status': baseStatus({
            last_check_at: '2026-09-02T10:00:00+00:00',
            last_success_at: '2026-09-02T10:00:00+00:00',
        }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
    });
    ok(s.server.dataset.state === 'ok', '4: successful check -> ok');
    contains(s.server.textContent, 'reachable', '4: states the server is reachable');
    contains(s.body.textContent, 'up to date', '4: up-to-date claim survives a real check');
    contains(s.channel.textContent, 'last successful check', '4: channel line is precise');

    s = await scenario({
        '/updates/status': baseStatus({ enabled: false }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
    });
    ok(s.server.dataset.state === 'off', '5: disabled -> off, not down');

    buildDom();
    let statusBody = baseStatus();
    let posted = 0;
    installClient({
        '/updates/status': () => statusBody,
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
        'POST /updates/check': () => {
            posted += 1;
            statusBody = baseStatus({
                last_check_at: '2026-09-02T11:00:00+00:00',
                last_check_error: 'TLS handshake failed',
            });
            throw new Error('Request timeout');
        },
    });
    await capturedInit();
    await drain();
    const clicked = dom['updates-check-btn']._fire('click');
    contains(dom['updates-server-line'].textContent, 'Contacting the update server',
        '6: click gives immediate feedback');
    ok(dom['updates-check-btn'].disabled === true, '6: the button locks while it works');
    await clicked;
    await drain();
    ok(posted === 1, '6: the check was posted once');
    ok(dom['updates-server-line'].dataset.state === 'down',
        '6: a timed-out call reports the outcome the device recorded');
    contains(dom['updates-error'].textContent, 'TLS handshake failed',
        '6: the recorded reason reaches the operator');
    ok(dom['updates-check-btn'].disabled === false, '6: the button is usable again');

    buildDom();
    let statusPolls = 0;
    installClient({
        '/updates/status': () => { statusPolls += 1; return baseStatus(); },
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
        'POST /updates/check': () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            throw err;
        },
    });
    await capturedInit();
    await drain();
    const pollsAfterLoad = statusPolls;
    await dom['updates-check-btn']._fire('click');
    await drain();
    ok(statusPolls === pollsAfterLoad, '7: a nav-away abort starts no landing poll');
    ok(dom['updates-error'].textContent === '', '7: a nav-away abort raises no error');
    ok(dom['updates-check-btn'].disabled === false, '7: the button is left usable');

    const findAll = (node, pred, out = []) => {
        (node.children || []).forEach((c) => {
            if (pred(c)) out.push(c);
            findAll(c, pred, out);
        });
        return out;
    };
    const items = (root) => findAll(root, (n) => n.className === 'settings-updates__item');

    await scenario({
        '/updates/status': baseStatus(),
        '/updates/vulnerabilities': {
            accepted: [{
                component: 'cups-libs', version: '2.4.19-r1', severity: 'high',
                cves: ['CVE-2018-6553'],
                assessments: { 'CVE-2018-6553': 'waiver_expired' },
                reasons: ['See https://ubuntu.com/security/CVE-2018-6553. The package lacks the relevant files.'
                    + ' Recipe: https://example.test/APKBUILD (subpackage). Review javascript:example.'],
            }],
        },
    });
    const [accepted] = items(dom['updates-accepted-list']);
    contains(accepted.textContent, 'review expired', 'an expired review remains visible as expired');
    const [review] = findAll(accepted, (n) => n.tagName === 'details');
    const reviewLinks = findAll(review, (n) => n.tagName === 'a');
    ok(reviewLinks.length === 2 && reviewLinks.every((link) => link.rel === 'noopener noreferrer'),
        'review links use HTTPS and open safely');
    ok(reviewLinks[0].href === 'https://ubuntu.com/security/CVE-2018-6553',
        'review links exclude trailing sentence punctuation');
    ok(findAll(review, (n) => n.tagName === 'li').length === 4, 'review text is split into readable points');
    const vulns = {
        summary: { total: 2, counts: { critical: 1, high: 1 }, report_version: '2.0.0' },
        findings: [
            { purl: 'pkg:pypi/fastapi@0.137.1', name: 'fastapi', version: '0.137.1',
                surface: 'python', cve: 'CVE-2026-0001', severity: 'high',
                fixed_in: '0.138.0', urls: ['https://nvd.nist.gov/vuln/detail/CVE-2026-0001'] },
            { purl: 'pkg:apk/alpine/openssl@3.5.0', name: 'openssl', version: '3.5.0',
                surface: 'alpine', cve: 'CVE-2026-0002', severity: 'critical',
                fixed_in: null, urls: ['javascript:alert(1)'] },
        ],
        unmatchable: ['pkg:golang/rclone'],
    };
    let componentFetches = 0;
    buildDom();
    installClient({
        '/updates/status': baseStatus({ last_success_at: '2026-09-22T10:00:00Z' }),
        '/updates/vulnerabilities': vulns,
        '/updates/sbom/summary': {
            total: 3, by_surface: { alpine: 2, python: 1, pwa: 0 }, unmatchable: 1,
            release_url: 'https://updates.example/releases/stable/2.0.0',
        },
        '/updates/sbom/components': () => {
            componentFetches += 1;
            return {
                total: 3, version: '2.0.0', generated: null,
                components: [
                    { name: 'openssl', version: '3.5.0', purl: 'pkg:apk/alpine/openssl@3.5.0',
                        surface: 'alpine', type: 'library', resolvable: true },
                    { name: 'rclone', version: null, purl: 'pkg:golang/rclone',
                        surface: 'alpine', type: 'library', resolvable: false },
                    { name: 'fastapi', version: '0.137.1', purl: 'pkg:pypi/fastapi@0.137.1',
                        surface: 'python', type: 'library', resolvable: true },
                ],
            };
        },
    });
    await capturedInit();
    await drain();

    const cveItems = items(dom['updates-cve-list']);
    ok(cveItems.length === 2, '8: every finding is listed in the panel');
    contains(cveItems[0].textContent, 'openssl', '8: critical sorts before high');
    ok(dom['updates-cve-count'].textContent === '2', '8: the collapsed header carries the count');
    ok(findAll(cveItems[0], (n) => n.tagName === 'a').length === 0,
        '8: a non-https advisory URL is never turned into a link');
    ok(findAll(cveItems[1], (n) => n.tagName === 'a' && /^https:/.test(n.href)).length === 1,
        '8: an https advisory URL is a link');
    ok(findAll(dom['updates-sbom-line'], (n) => n.tagName === 'a').length === 0,
        '8: no link sends the admin to the gated update server');
    ok(!dom['updates-unmatchable'].classList.contains('hidden'),
        '8: unchecked components are still called out');

    dom['updates-cve-search'].value = 'FAST';
    await dom['updates-cve-search']._fire('input');
    await drain();
    ok(items(dom['updates-cve-list']).length === 1, '9: search narrows the list, case-insensitively');
    dom['updates-cve-search'].value = '';
    dom['updates-cve-severity'].value = 'critical';
    await dom['updates-cve-severity']._fire('change');
    await drain();
    ok(items(dom['updates-cve-list']).length === 1, '9: the severity filter narrows the list');

    ok(componentFetches === 0, '10: the inventory is not fetched while collapsed');
    dom['updates-sbom-details'].open = true;
    await dom['updates-sbom-details']._fire('toggle');
    await drain();
    ok(componentFetches === 1, '10: opening the section fetches the inventory once');
    const groups = findAll(dom['updates-sbom-groups'], (n) => n.tagName === 'details');
    ok(groups.length === 2, '10: components are grouped by surface');
    ok(items(dom['updates-sbom-groups']).length === 3, '10: every component is listed');
    const fastapiRow = items(dom['updates-sbom-groups']).find((n) => n.textContent.includes('fastapi'));
    ok(fastapiRow && findAll(fastapiRow, (n) => /chip--high/.test(n.className)).length === 1,
        '10: a vulnerable component carries its worst severity');

    dom['updates-sbom-filter'].value = 'vulnerable';
    await dom['updates-sbom-filter']._fire('change');
    ok(items(dom['updates-sbom-groups']).length === 2, '11: "with known vulnerabilities" filter');
    dom['updates-sbom-filter'].value = 'unversioned';
    await dom['updates-sbom-filter']._fire('change');
    const unversioned = items(dom['updates-sbom-groups']);
    ok(unversioned.length === 1 && unversioned[0].textContent.includes('rclone'),
        '11: "not checkable" filter shows only components without a version');

    dom['updates-sbom-filter'].value = '';
    dom['updates-sbom-search'].value = 'purl-that-matches-nothing';
    await dom['updates-sbom-search']._fire('input');
    await drain();
    ok(items(dom['updates-sbom-groups']).length === 0, '12: a search with no hit empties the list');
    ok(dom['updates-sbom-shown'].textContent !== '', '12: and says so instead of going blank');

    ok(dom['updates-compare-details'].classList.contains('hidden'),
        '13: no offer, no comparison section');

    const comparison = {
        available: true, installed_version: '2.0.0', candidate_version: '2.0.1',
        fetched_at: '2026-09-22T10:00:00Z', installed_report: true, candidate_report: true,
        sbom_error: '', cve_error: '',
        vulnerabilities: {
            comparable: true,
            fixed: [{ name: 'curl', purl: 'pkg:apk/alpine/curl@8.13', cve: 'CVE-2026-0002',
                severity: 'critical', fixed_in: '8.14', urls: [] }],
            introduced: [],
            remaining: [{ name: 'openssl', purl: 'pkg:apk/alpine/openssl@3.5.1', cve: 'CVE-2026-0001',
                severity: 'high', fixed_in: null, urls: [] }],
        },
        components: {
            comparable: true,
            changed: [{ name: 'curl', surface: 'alpine', purl: 'pkg:apk/alpine/curl@8.14',
                old_version: '8.13', new_version: '8.14' }],
            added: [{ name: 'httpx', surface: 'python', purl: 'pkg:pypi/httpx@0.28.1',
                old_version: null, new_version: '0.28.1' }],
            removed: [],
        },
    };
    buildDom();
    installClient({
        '/updates/status': baseStatus({
            last_success_at: '2026-09-22T10:00:00Z',
            pending: { version: '2.0.1', kind: 'security', summary: '', reboot_required: false,
                requires_offline_update: false, staged: true },
        }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
        '/updates/compare': comparison,
    });
    await capturedInit();
    await drain();
    ok(!dom['updates-compare-details'].classList.contains('hidden'),
        '13: an offer shows the comparison');
    contains(dom['updates-compare-title'].textContent, '2.0.1', '13: titled with the offered version');
    contains(dom['updates-compare-chips'].textContent, '1', '13: header counts what is fixed');
    const vulnGroups = findAll(dom['updates-compare-vulns'], (n) => n.tagName === 'details');
    ok(vulnGroups.length === 3, '13: fixed / new / still-open groups');
    contains(vulnGroups[0].textContent, 'CVE-2026-0002', '13: the fixed CVE is listed');
    ok(vulnGroups[0].open === true, '13: "fixed" opens by default');
    ok(vulnGroups[1].open === false, '13: an empty group stays closed');
    const compGroups = findAll(dom['updates-compare-components'], (n) => n.tagName === 'details');
    contains(compGroups[0].textContent, '8.13', '13: an update shows the installed version');
    contains(compGroups[0].textContent, '8.14', '13: and the new one');
    contains(dom['updates-pending-body'].textContent, '2.0.1',
        '13: the pending block points at the comparison');

    dom['updates-compare-search'].value = 'httpx';
    await dom['updates-compare-search']._fire('input');
    await drain();
    ok(items(dom['updates-compare-components']).length === 1, '14: search narrows the comparison');
    ok(items(dom['updates-compare-vulns']).length === 0, '14: across both halves');

    buildDom();
    installClient({
        '/updates/status': baseStatus({ last_success_at: '2026-09-22T10:00:00Z' }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
        '/updates/compare': Object.assign({}, comparison, {
            cve_error: 'signature verification failed',
            vulnerabilities: { comparable: false, fixed: [], introduced: [], remaining: [] },
        }),
    });
    await capturedInit();
    await drain();
    contains(dom['updates-compare-meta'].textContent, 'signature verification failed',
        '15: a failed side is named');
    ok(findAll(dom['updates-compare-vulns'], (n) => n.tagName === 'details').length === 0,
        '15: and no empty "fixed 0" groups are drawn for it');

    buildDom();
    installClient({
        '/updates/status': baseStatus({ last_success_at: '2026-09-22T10:00:00Z' }),
        '/updates/vulnerabilities': {
            summary: { total: 0, counts: {}, report_version: null },
            findings: [],
            unmatchable: ['pkg:pypi/fastapi@0.137.1', 'pkg:golang/rclone'],
        },
        '/updates/sbom/summary': null,
    });
    await capturedInit();
    await drain();
    const severityText = dom['updates-severity-row'].textContent;
    contains(severityText, 'no verified vulnerability report',
        '16: a missing report is named as missing');
    ok(!severityText.includes('No known vulnerabilities'),
        '16: and is never reported as no known vulnerabilities');
    ok(dom['updates-cve-count'].textContent === '',
        '16: the collapsed header shows no count for an unchecked version');

    buildDom();
    installClient({
        '/updates/status': baseStatus({ last_success_at: '2026-09-22T10:00:00Z' }),
        '/updates/vulnerabilities': {
            summary: { total: 1, counts: { low: 1 }, report_version: '2.0.0',
                report_generated: '2026-08-30T00:00:00+00:00',
                suppressed_total: 2, suppressed_worst_severity: 'critical' },
            findings: [{ purl: 'pkg:pypi/a@1', name: 'a', version: '1', surface: 'python',
                cve: 'CVE-1', severity: 'low', fixed_in: null, urls: [] }],
            unmatchable: [],
            report_generated: '2026-08-30T00:00:00+00:00',
            report_age_days: 25, report_max_age_days: 14, report_stale: true,
            report_error: 'HTTP 503', report_error_at: '2026-09-24T03:00:00+00:00',
        },
        '/updates/sbom/summary': null,
    });
    await capturedInit();
    await drain();
    const facts = dom['updates-severity-row'].textContent;
    contains(facts, 'not affected', '17: waived findings are counted');
    contains(facts, 'highest severity: critical', '17: with their highest severity');
    contains(facts, 'report generated', '17: the report carries its date');
    contains(facts, '25 days old', '17: a stale report is flagged');
    contains(facts, 'HTTP 503', '17: a failed refresh is named');

    buildDom();
    installClient({
        '/updates/status': baseStatus({
            last_success_at: '2026-09-22T10:00:00Z',
            pending: { version: '2.0.1', kind: 'security', summary: '', reboot_required: false,
                requires_offline_update: false, staged: true },
        }),
        '/updates/vulnerabilities': null,
        '/updates/sbom/summary': null,
        '/updates/compare': Object.assign({}, comparison, {
            vulnerabilities: {
                comparable: true, scope: 'update', fixed: [], introduced: [], remaining: [],
                reclassified: [{ name: 'openssl', purl: 'pkg:apk/alpine/openssl@3.5.1',
                    cve: 'CVE-2026-0003', severity: 'high', fixed_in: null, urls: [],
                    status: 'not_affected', previous_status: 'affected' }],
                system_fixed: [{ name: 'curl', purl: 'pkg:apk/alpine/curl@8.13',
                    cve: 'CVE-2026-0002', severity: 'critical', fixed_in: '8.14', urls: [],
                    status: 'affected', surfaces: ['alpine'] }],
                system_introduced: [],
            },
        }),
    });
    await capturedInit();
    await drain();
    const groups18 = findAll(dom['updates-compare-vulns'], (n) => n.tagName === 'details');
    ok(groups18.length === 5, '18: fixed/new/open plus re-triaged and system-fixed groups');
    ok(!groups18[0].textContent.includes('CVE-2026-0002'),
        '18: a system package fix is not listed as fixed by this update');
    contains(groups18[4].textContent, 'CVE-2026-0002', '18: it is listed as a system component fix');
    contains(groups18[3].textContent, '→', '18: a re-triaged finding shows the status change');
    contains(dom['updates-compare-meta'].textContent, 'GADNET application only',
        '18: the scope of an over-the-air update is stated');
    contains(dom['updates-compare-chips'].textContent, 'system components',
        '18: the header counts system changes apart');

    const pkgScenario = async (packages, extra) => {
        buildDom();
        installClient({
            '/updates/status': baseStatus(Object.assign({
                last_success_at: '2026-09-22T10:00:00Z', packages }, extra || {})),
            '/updates/vulnerabilities': null,
            '/updates/sbom/summary': null,
        });
        await capturedInit();
        await drain();
        return dom['updates-packages-body'].textContent;
    };
    const pkgBase = { enabled: true, background: true, available: [], last_run_at: '2026-09-24T03:00:00Z', changed: [],
        held_back: [], stale_processes: [], last_error: null };
    let pkgText = await pkgScenario(Object.assign({}, pkgBase,
        { last_result: 'upgrade_failed', needs_attention: true }));
    contains(pkgText, 'did not complete', '19: upgrade_failed has its own label');
    ok(!pkgText.includes('No package upgrades'), '19: and never reads as no updates');
    contains(pkgText, 'needs attention', '19: a failure without an error text still warns');
    pkgText = await pkgScenario(Object.assign({}, pkgBase,
        { last_result: 'future_failure', needs_attention: true }));
    contains(pkgText, 'unrecognised', '19: an unknown result is shown as a failure');
    pkgText = await pkgScenario(Object.assign({}, pkgBase, { background: false,
        last_result: 'available', needs_attention: false, available: ['openssh', 'unbound'] }));
    contains(pkgText, 'only together with a GADNET update', '19: check-only says who installs');
    contains(pkgText, '(2): openssh, unbound', '19: waiting packages are named');
    ok(!pkgText.includes('needs attention'), '19: waiting packages are not a failure');
    await pkgScenario(Object.assign({}, pkgBase,
        { last_result: 'ok', needs_attention: false, stale_processes: ['unbound', 'hostapd'] }),
    { reboot_required: true });
    contains(dom['updates-pending-body'].textContent, 'unbound, hostapd',
        '19: the reboot notice names the stale processes');

    buildDom();
    installClient({
        '/updates/status': baseStatus({ last_success_at: '2026-10-27T09:00:00Z' }),
        '/updates/vulnerabilities': {
            summary: { total: 0, counts: {}, report_version: '2.0.0', matched_components: 1, unique_components: 2 },
            findings: [], unmatchable: ['pkg:pypi/old@1.0'],
            unmatchable_reasons: { 'pkg:pypi/old@1.0': 'outside_report' },
        },
        '/updates/sbom/summary': {
            total: 2, by_surface: { pwa: 1, alpine: 1 }, kernel_inventory_matches: false,
            inventory_kernel: '6.18.52-r0', runtime_kernel: '6.18.58-0-rpi',
        },
    });
    await capturedInit(); await drain();
    contains(dom['updates-unmatchable'].textContent, '1 of 2 unique components (50%)', 'coverage uses unique purls');
    contains(dom['updates-unmatchable'].textContent, 'pkg:pypi/old@1.0', 'unchecked package is inspectable');
    contains(dom['updates-unmatchable'].textContent, 'Outside the report scan scope', 'unchecked reason distinguishes missing scope');
    contains(dom['updates-severity-row'].textContent, 'Unchecked components remain unknown', 'zero findings never implies all components clean');
    contains(dom['updates-inventory-warning'].textContent, '6.18.52-r0', 'kernel drift names recorded version');
    contains(dom['updates-inventory-warning'].textContent, '6.18.58-0-rpi', 'kernel drift names running version');
    ok(!dom['updates-inventory-warning'].classList.contains('hidden'), 'kernel drift is prominent');
    contains(dom['updates-sbom-line'].textContent, 'Build tooling', 'build dependencies are labelled accurately');

    buildDom();
    const unchecked = Array.from({ length: 45 }, (_, i) => `pkg:apk/alpine/package-${i}@1.0`);
    installClient({
        '/updates/status': baseStatus({}),
        '/updates/vulnerabilities': {
            summary: { total: 0, counts: {}, report_version: '2.0.0', matched_components: 5, unique_components: 50 },
            findings: [], unmatchable: unchecked,
            unmatchable_reasons: Object.fromEntries(unchecked.map(p => [p, 'outside_report'])),
        },
        '/updates/sbom/summary': { total: 50, by_surface: { alpine: 50 } },
        '/updates/keys': { preview: true },
    });
    await capturedInit(); await drain();
    const coverage = dom['updates-unmatchable'];
    const visibleRows = () => findAll(coverage, n => n.className === 'settings-updates__unchecked-row');
    ok(visibleRows().length === 20, 'unchecked list renders one page, not hundreds of bullets');
    contains(coverage.textContent, 'different package set', 'scope explanation names the cause and required remediation');
    const nextPage = findAll(coverage, n => n.tagName === 'button' && n.textContent === 'Next')[0];
    await nextPage._fire('click');
    contains(visibleRows()[0].textContent, 'package-20', 'next page advances the actual records');
    const searchUnchecked = findAll(coverage, n => n.tagName === 'input')[0];
    searchUnchecked.value = 'package-44@'; await searchUnchecked._fire('input');
    ok(visibleRows().length === 1, 'search filters unchecked rows and resets pagination');
    contains(dom['updates-keys-line'].textContent, 'Local preview', 'demo signing keys are not presented as a device failure');

    for (const fragment of ['updates-cve-details', 'updates-sbom-details']) {
        buildDom();
        const general = makeEl('DIV');
        general.id = 'settings-tab-general';
        const updates = makeEl('DIV');
        updates.id = 'settings-tab-updates';
        const buttons = ['general', 'updates'].map((name) => {
            const button = makeEl('BUTTON');
            button.dataset.settingsTab = name;
            return button;
        });
        doc.querySelectorAll = (selector) => ({
            '.settings-tab-nav [data-settings-tab]': buttons,
            '.settings-tab-panel': [general, updates],
        })[selector] || [];
        const summary = makeEl('SUMMARY');
        let focused = false;
        let scrolled = false;
        summary.focus = ({ preventScroll }) => { focused = preventScroll; };
        const details = makeEl('DETAILS');
        details.isConnected = true;
        details.closest = (selector) => selector === '.settings-tab-panel' ? updates : null;
        details.querySelector = (selector) => selector === 'summary' ? summary : null;
        details.scrollIntoView = ({ block }) => { scrolled = block === 'start'; };
        dom[fragment] = details;
        win.location = { hash: '#' + fragment };
        let inventoryRequests = 0;
        installClient({
            '/updates/status': baseStatus({}),
            '/updates/sbom/components': () => {
                inventoryRequests++;
                return { components: [] };
            },
        });
        await capturedInit();
        await drain();
        ok(!updates.hidden && general.hidden && buttons[1].tabIndex === 0,
            fragment + ' opens its settings tab');
        ok(details.open && focused && scrolled, fragment + ' opens and focuses its disclosure');
        ok(inventoryRequests === (fragment === 'updates-sbom-details' ? 1 : 0),
            fragment + ' loads component details only when inventory is open');
    }

    console.log(`${pass} passed, ${fail} failed`);
    process.exit(fail === 0 ? 0 : 1);
})().catch((err) => {
    console.error('harness crashed:', err);
    process.exit(1);
});
