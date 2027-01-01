'use strict';

const fs = require('fs');
const path = require('path');

const root = process.argv[2] || path.resolve(__dirname, '..', '..');
const emit = (payload) => {
    console.log(JSON.stringify(payload));
    process.exit(0);
};

class FakeElement {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.dataset = {};
        this.attributes = {};
        this.className = '';
        this.title = '';
        this.hidden = false;
        this.required = false;
        this.htmlFor = '';
        this._text = '';
        this._value = '';
        this.listeners = {};
    }
    get textContent() {
        return this._text + this.children.map(c => c.textContent).join('');
    }
    set textContent(v) { this._text = String(v); this.children = []; }
    get firstChild() { return this.children[0] || this; }
    appendChild(c) { this.children.push(c); return c; }
    append(...cs) { cs.forEach(c => this.appendChild(typeof c === 'string' ? textNode(c) : c)); }
    replaceChildren(...cs) { this.children = []; cs.forEach(c => this.appendChild(c)); }
    setAttribute(k, v) { this.attributes[k] = String(v); }
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); }
    classList = { add() {}, remove() {} };
    get options() { return this._all().filter(e => e.tagName === 'OPTION'); }
    get selectedOptions() { return this.options.filter(o => o.value === this.value); }
    get value() { return this.tagName === 'SELECT' ? this._value : this._value; }
    set value(v) { this._value = String(v); }
    remove(i) {
        const opt = this.options[i];
        const drop = (el) => { el.children = el.children.filter(c => c !== opt); el.children.forEach(drop); };
        drop(this);
    }
    querySelectorAll(sel) {
        const tag = sel.toUpperCase();
        return this._all().filter(e => e.tagName === tag).map(e => Object.assign(e, {
            remove: () => { this.children = this.children.filter(c => c !== e); },
        }));
    }
    _all() {
        const out = [];
        const walk = (el) => el.children.forEach(c => { out.push(c); walk(c); });
        walk(this);
        return out;
    }
}
const textNode = (t) => { const n = new FakeElement('#text'); n._text = t; return n; };

const byId = {};
const el = (id, tag) => (byId[id] = Object.assign(new FakeElement(tag), { id }));
['assignment-list', 'assignment-scope', 'assignment-action', 'assignment-zone-id',
    'assignment-device-uuid', 'assignment-username'].forEach(id => el(id, 'select'));
['assignment-priority', 'assignment-enabled', 'delete-item-type', 'delete-item-id']
    .forEach(id => el(id, 'input'));
['assignment-action-hint', 'delete-message'].forEach(id => el(id, 'small'));
el('assignment-target-label', 'label');
['assignment-list', 'assignment-zone-id', 'assignment-device-uuid', 'assignment-username']
    .forEach(id => byId[id].appendChild(new FakeElement('option')));
byId['assignment-action']._value = 'block';

globalThis.window = globalThis;
globalThis.document = {
    getElementById: (id) => byId[id] || null,
    createElement: (tag) => new FakeElement(tag),
    createDocumentFragment: () => new FakeElement('#fragment'),
    createTextNode: textNode,
};
globalThis.extractError = (e) => ({ message: String((e && e.message) || e) });
globalThis.GadnetLogger = { log() {}, warn() {}, error() {}, debug() {} };

try {
    require(path.resolve(root, 'router/api/static/js/dns-filter-custom.js'));
} catch (err) {
    emit({ loadError: String((err && err.stack) || err) });
}

const pl = JSON.parse(fs.readFileSync(path.resolve(root, 'router/api/static/data/i18n/pl/messages.json'), 'utf8'));
const SRC = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const DEV = '22222222-3333-4444-5555-666666666666';
const posted = [];
const manager = {
    API_BASE: '/admin/api/dns-filter',
    namedLists: [{ list_id: 'L1', name: 'Homework', list_type: 'whitelist', domains: ['a.pl', 'b.pl'] }],
    sources: [{
        source_id: SRC, name: 'StevenBlack', list_type: 'blacklist', origin: 'gadnet',
        domain_count: 81234, enabled: true,
    }],
    zones: [{ zone_id: 'guest', zone_name: 'Goście' }],
    listAssignments: [],
    elements: {
        listAssignmentForm: { reset() {} }, listAssignmentModal: {}, deleteModal: {},
        assignmentsTbody: new FakeElement('tbody'),
    },
    _t: (key, fallback) => pl[key] || fallback,
    _formatNumber: (n) => String(n),
    _setIconImg() {},
    _populateZoneSelect() {},
    _openModal() {},
    _closeModal() {},
    _setSubmitting() {},
    _loadSources: async () => {},
    _showTableLoading() {},
    _clearTable() {},
    _apiCall: async (url, opts) => {
        if (opts && opts.method === 'POST') posted.push(JSON.parse(opts.body));
        if (url.split('?')[0] === '/admin/api/devices') {
            return { ok: true, json: async () => ({ devices: [{ device_uuid: DEV, device_name: 'Tablet Zosi' }] }) };
        }
        if (url === '/admin/api/users') {
            return { ok: true, json: async () => ({ users: [{ username: 'anna', display_name: 'Anna' }] }) };
        }
        return { ok: true, json: async () => ({}) };
    },
};

const ctrl = new globalThis.DNSFilterCustom(manager);
const cases = {};
const run = async (name, fn) => {
    try {
        cases[name] = await fn();
    } catch (err) {
        cases[name] = { error: String((err && err.stack) || err) };
    }
};

(async () => {
    await ctrl._ensureTargetNames();

    await run('source_row_for_a_user', () => {
        const row = ctrl._createAssignmentRow({
            assignment_id: 'x', source_id: SRC, list_id: null, scope: 'user',
            username: 'anna', action: 'allow', priority: 100, enabled: true,
        });
        return { cells: row.children.map(c => c.textContent) };
    });

    await run('named_list_row_for_a_device', () => {
        const row = ctrl._createAssignmentRow({
            assignment_id: 'y', list_id: 'L1', source_id: null, scope: 'device',
            device_uuid: DEV, action: 'allow', priority: 5, enabled: false,
        });
        return { cells: row.children.map(c => c.textContent) };
    });

    await run('picker_offers_subscribed_and_named_lists', async () => {
        await ctrl._openListAssignmentModal({ sourceId: SRC });
        const select = byId['assignment-list'];
        const groups = select._all().filter(e => e.tagName === 'OPTGROUP');
        const selectedBefore = select.value;
        const actionBefore = byId['assignment-action'].value;
        byId['assignment-action'].value = 'allow';
        ctrl._updateActionHint();
        return {
            groups: groups.map(g => g.label),
            options: select.options.slice(1).map(o => ({ value: o.value, text: o.textContent, type: o.dataset.listType })),
            selectedBefore,
            actionBefore,
            reversedHint: byId['assignment-action-hint'].textContent,
        };
    });

    await run('scope_switch_points_label_at_visible_select', () => {
        ctrl._handleAssignmentScopeChange('user');
        return {
            htmlFor: byId['assignment-target-label'].htmlFor,
            label: byId['assignment-target-label'].textContent,
            userHidden: byId['assignment-username'].hidden,
            zoneHidden: byId['assignment-zone-id'].hidden,
        };
    });

    await run('submit_sends_source_id', async () => {
        byId['assignment-list'].value = `source:${SRC}`;
        byId['assignment-scope'].value = 'user';
        byId['assignment-username'].value = 'anna';
        byId['assignment-action'].value = 'block';
        byId['assignment-priority'].value = '100';
        byId['assignment-enabled'].checked = true;
        await ctrl._handleListAssignmentSubmit({ preventDefault() {}, target: {} });
        return { posted: posted[posted.length - 1] };
    });

    emit({ cases });
})();
