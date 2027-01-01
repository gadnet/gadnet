'use strict';

const fs = require('fs');
const vm = require('vm');

const scriptPath = process.argv[2];
const config = JSON.parse(process.argv[3] || '{}');
const filterIds = config.filterIds || [];
const values = config.values || {};

function makeNode(id) {
    const node = {
        id: id,
        value: '',
        hidden: false,
        disabled: false,
        type: '',
        className: '',
        dataset: {},
        style: {},
        attributes: {},
        children: [],
        ownText: '',
        classList: { add() {}, remove() {}, toggle() {} },
        handlers: {},
        addEventListener(type, fn) {
            (this.handlers[type] = this.handlers[type] || []).push(fn);
        },
        removeEventListener() {},
        setAttribute(name, value) { this.attributes[name] = String(value); },
        getAttribute(name) { return this.attributes[name]; },
        removeAttribute(name) { delete this.attributes[name]; },
        appendChild(child) { this.children.push(child); return child; },
        replaceChildren() { this.children = []; this.ownText = ''; },
        querySelector() { return null; },
        querySelectorAll() { return []; }
    };
    Object.defineProperty(node, 'textContent', {
        get() {
            return this.ownText + this.children.map(function(c) {
                return c.textContent;
            }).join('');
        },
        set(value) {
            this.children = [];
            this.ownText = value === null || value === undefined ? '' : String(value);
        }
    });
    return node;
}

const nodes = new Map();
filterIds.forEach(function(id) { nodes.set(id, makeNode(id)); });

const document = {
    getElementById(id) {
        if (nodes.has(id)) return nodes.get(id);
        if (String(id).indexOf('filter-') === 0) return null;
        const node = makeNode(id);
        nodes.set(id, node);
        return node;
    },
    createElement(tag) { return makeNode(tag); },
    addEventListener() {}
};

const requests = [];
const response = config.response || null;

const storage = Object.assign({}, config.storage || {});
const localStorageStub = {
    getItem(key) {
        return Object.prototype.hasOwnProperty.call(storage, key) ? storage[key] : null;
    },
    setItem(key, value) { storage[key] = String(value); },
    removeItem(key) { delete storage[key]; }
};

const window = {
    location: { search: config.search || '' },
    localStorage: localStorageStub,
    APIClient: {
        get(url) {
            requests.push(url);
            if (response && url.indexOf('/admin/api/audit/logs') === 0) {
                return Promise.resolve(JSON.parse(JSON.stringify(response)));
            }
            return Promise.reject(new Error('harness: no response'));
        }
    },
    registerPageBootstrap(name, fn) { window._init = fn; }
};

const sandbox = { window, document, console, setTimeout, clearTimeout, Promise, Date, URLSearchParams, TextEncoder };
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(scriptPath, 'utf8'), sandbox, { filename: scriptPath });

async function flush() {
    for (let i = 0; i < 10; i++) {
        await new Promise(function(resolve) { setTimeout(resolve, 0); });
    }
}

function lastLogRequest() {
    for (let i = requests.length - 1; i >= 0; i--) {
        if (requests[i].indexOf('/admin/api/audit/logs') === 0) return requests[i];
    }
    return null;
}

function findByEventType(node, type) {
    if (!node) return null;
    if (node.dataset && node.dataset.eventType === type) return node;
    const kids = node.children || [];
    for (let i = 0; i < kids.length; i++) {
        const hit = findByEventType(kids[i], type);
        if (hit) return hit;
    }
    return null;
}

function fireClick(node) {
    const handlers = (node && node.handlers && node.handlers.click) || [];
    handlers.forEach(function(fn) { fn({ stopPropagation() {} }); });
}

(async function main() {
    if (typeof window._init !== 'function') {
        console.log(JSON.stringify({ error: 'registerPageBootstrap was never called' }));
        process.exit(1);
    }

    window._init({ signal: null });
    await flush();
    const defaultUrl = lastLogRequest();

    const hideClicks = config.hideClick || [];
    const missedClicks = [];
    for (let i = 0; i < hideClicks.length; i++) {
        const target = findByEventType(nodes.get('audit-tbody'), hideClicks[i]);
        if (!target) { missedClicks.push(hideClicks[i]); continue; }
        fireClick(target);
        await flush();
    }
    const hideUrl = hideClicks.length ? lastLogRequest() : null;

    Object.keys(values).forEach(function(id) {
        const node = nodes.get(id);
        if (node) node.value = values[id];
    });
    const form = nodes.get('audit-filter-form');
    const submit = form && form.handlers.submit && form.handlers.submit[0];
    if (!submit) {
        console.log(JSON.stringify({ error: 'no submit handler bound on audit-filter-form' }));
        process.exit(1);
    }
    submit({ preventDefault() {} });
    await flush();
    const filteredUrl = lastLogRequest();

    let clearedUrl = null;
    if (config.clearAfter) {
        fireClick(nodes.get('filter-clear'));
        await flush();
        clearedUrl = lastLogRequest();
    }

    const chips = nodes.has('audit-active-filters')
        ? nodes.get('audit-active-filters').children.map(function(c) { return c.textContent; })
        : [];
    const seen = function(id, prop) {
        return nodes.has(id) ? nodes.get(id)[prop] : null;
    };

    console.log(JSON.stringify({
        defaultUrl: defaultUrl,
        hideUrl: hideUrl,
        missedClicks: missedClicks,
        clearedUrl: clearedUrl,
        storage: storage,
        excludeEventValue: seen('filter-exclude-event', 'value'),
        filteredUrl: filteredUrl,
        requestCount: requests.length,
        chips: chips,
        counterText: seen('audit-count', 'textContent'),
        counterTitle: nodes.has('audit-count')
            ? nodes.get('audit-count').getAttribute('title') || null
            : null,
        pageInfo: seen('audit-page-info', 'textContent'),
        clearDisabled: seen('filter-clear', 'disabled'),
        emptyHidden: seen('audit-empty', 'hidden'),
        emptyFilteredHidden: seen('audit-empty-filtered', 'hidden'),
        nextDisabled: seen('audit-next', 'disabled'),
        tableHidden: seen('audit-table', 'hidden')
    }));
})();
