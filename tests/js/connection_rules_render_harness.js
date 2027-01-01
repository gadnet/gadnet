'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

const RULES = [
    { rule_id: 'allow', rule_type: 'allow_communication', effective_action: 'allow', from_device: 'aa:00:00:00:00:01', to_device: 'aa:00:00:00:00:02', ports: [443], protocols: ['tcp'], active: true, enforced: true, unresolved_peers: [] },
    { rule_id: 'see', rule_type: 'see_network', effective_action: 'block', from_device: 'aa:00:00:00:00:01', to_device: 'aa:00:00:00:00:03', ports: [], protocols: ['tcp'], active: true, enforced: true, unresolved_peers: [] },
    { rule_id: 'log', rule_type: 'log_only', effective_action: 'log', from_device: 'aa:00:00:00:00:02', to_device: 'aa:00:00:00:00:03', ports: [], protocols: ['tcp'], active: true, enforced: true, unresolved_peers: [] },
    { rule_id: 'off', rule_type: 'block_communication', effective_action: 'block', from_device: 'aa:00:00:00:00:02', to_device: 'aa:00:00:00:00:04', ports: [], protocols: ['tcp'], active: true, enforced: false, unresolved_peers: [] },
    { rule_id: 'peer', rule_type: 'quarantine', effective_action: 'block', from_device: 'aa:00:00:00:00:05', to_device: 'aa:00:00:00:00:04', ports: [], protocols: ['tcp'], active: true, enforced: true, unresolved_peers: ['aa:00:00:00:00:05'] },
    { rule_id: 'legacy-log', rule_type: 'log_only', from_device: 'aa:00:00:00:00:01', to_device: 'aa:00:00:00:00:04', ports: [], protocols: ['tcp'], active: true, enforced: true, unresolved_peers: [] },
];

function makeEl(id) {
    const el = {
        id,
        value: '',
        hidden: false,
        textContent: '',
        innerHTML: '',
        _classes: new Set(),
        children: [],
        classList: {
            add: (c) => el._classes.add(c),
            remove: (c) => el._classes.delete(c),
            toggle: (c, on) => (on ? el._classes.add(c) : el._classes.delete(c)),
            contains: (c) => el._classes.has(c),
        },
        setAttribute() {},
        addEventListener() {},
        querySelector() { return null; },
        querySelectorAll() { return []; },
        appendChild(child) { el.children.push(child); return child; },
        remove() {},
        focus() {},
        closest() { return el._card || null; },
    };
    return el;
}

const elements = new Map();
for (const id of ['rules-content', 'rules-cards', 'rules-loading', 'rules-live-region', 'filter-search', 'filter-type',
    'total-rules', 'allow-rules', 'block-rules', 'unenforced-rules']) {
    elements.set(id, makeEl(id));
}
elements.get('unenforced-rules')._card = makeEl('unenforced-card');

globalThis.window = globalThis;
globalThis.document = {
    readyState: 'loading',
    documentElement: { lang: 'en' },
    body: makeEl('body'),
    activeElement: null,
    getElementById: (id) => elements.get(id) || null,
    createElement: (tag) => makeEl(tag),
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener() {},
    removeEventListener() {},
};
globalThis.location = { search: process.env.CR_SEARCH || '' };
globalThis.addEventListener = () => {};
globalThis.HTMLSecurity = {
    escapeHtml: (s) => String(s === null || s === undefined ? '' : s)
        .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;'),
};
globalThis.GadnetLogger = { log() {}, warn() {}, error() {}, debug() {} };
globalThis.AdminTableManager = class {
    constructor() { this.currentPreset = 'all'; this.selectedItems = new Set(); }
    init() {}
    setOnChipRemove() {}
    setOnClearFilters() {}
    sortData(d) { return d; }
    updateFilterChips() {}
    clearStaleSelections() {}
    isSelected() { return false; }
    getAriaSort() { return 'none'; }
    getSortIndicator() { return ''; }
    attachSortListeners() {}
};
globalThis.ConnectionBuilder = class {
    async init() {}
    on() {}
    destroy() {}
};
globalThis.APIClient = {
    get: async (p) => (p === '/network-map/connections' ? RULES : []),
};

let manager;
try {
    const src = fs.readFileSync(path.resolve(root, 'router/api/static/js/connection-rules-manager.js'), 'utf8');
    // eslint-disable-next-line no-new-func
    manager = new Function(`${src}\nreturn ConnectionRulesManager;`)();
} catch (err) {
    emit({ error: `load failed: ${err && err.stack}` });
}

(async () => {
    try {
        await manager.init();
    } catch (err) {
        emit({ error: `init failed: ${err && err.stack}` });
    }
    const html = elements.get('rules-content').innerHTML;
    const rows = {};
    for (const chunk of html.split('<tr data-rule-id="').slice(1)) {
        const id = chunk.slice(0, chunk.indexOf('"'));
        const badges = [...chunk.matchAll(/<span class="badge badge-(\w+)"[^>]*>([^<]*)<\/span>/g)]
            .map((m) => ({ tone: m[1], text: m[2] }));
        rows[id] = { action: badges[0], status: badges[1], fallbackNote: chunk.includes('Not implemented') };
    }
    emit({
        rows,
        stats: {
            total: elements.get('total-rules').textContent,
            allow: elements.get('allow-rules').textContent,
            block: elements.get('block-rules').textContent,
            unenforced: elements.get('unenforced-rules').textContent,
            attention: elements.get('unenforced-rules')._card._classes.has('stat-card-attention'),
        },
        search: elements.get('filter-search').value,
        loadingHidden: elements.get('rules-loading').hidden,
    });
})();
