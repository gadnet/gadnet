'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

function loadControllers(document, Option, globals = {}) {
    const window = { registerPageBootstrap() {} };
    const context = vm.createContext({ document, Option, AbortController, window, ...globals });
    for (const file of ['dns-filter.js', 'dns-filter-categories.js', 'dns-filter-conditional.js', 'tls-fingerprint.js']) {
        const source = fs.readFileSync(path.join(__dirname, '../../router/api/static/js', file), 'utf8');
        vm.runInContext(source, context);
    }
    return {
        Categories: context.window.DNSFilterCategories,
        Conditional: context.window.DNSFilterConditional,
        Filter: vm.runInContext('DNSFilterManager', context),
        TLS: vm.runInContext('TLSFingerprintManager', context),
        window,
    };
}

test('saving a category policy preserves mixed schedules and stored exceptions', () => {
    const block = { category: 'gambling', action: 'block', schedule: null };
    const scheduled = { category: 'games', action: 'block', schedule: { timezone: 'Europe/Warsaw' } };
    const allow = { category: 'news', action: 'allow' };
    const hidden = { category: 'streaming', action: 'block', comment: 'Keep this rule' };
    const shared = { timezone: 'Europe/Warsaw', monday: [{ start: '08:00', end: '10:00' }] };
    const scheduleOption = { checked: false };
    const cards = [
        { dataset: { category: 'gambling', action: 'block' } },
        { dataset: { category: 'games', action: 'block' } },
        { dataset: { category: 'news', action: 'allow' } },
        { dataset: { category: 'shopping', action: 'block' } },
    ];
    const { Categories } = loadControllers({
        addEventListener() {},
        querySelectorAll: () => cards,
        getElementById: () => scheduleOption,
    });
    const editor = new Categories({
        editingPolicyId: 'family',
        policies: [{ policy_id: 'family', category_rules: [block, scheduled, allow, hidden] }],
        _readSchedulePicker: () => shared,
    });
    const read = () => Array.from(editor._readCategoryRules(), rule => ({ ...rule }));

    assert.deepEqual(read(), [block, scheduled, allow, hidden,
        { category: 'shopping', action: 'block', schedule: null }]);

    cards[0].dataset.action = 'allow';
    assert.deepEqual(read().map(rule => rule.category), ['games', 'news', 'streaming', 'shopping']);

    scheduleOption.checked = true;
    assert.deepEqual(read(), [
        { ...scheduled, schedule: shared }, allow, { ...hidden, schedule: shared },
        { category: 'shopping', action: 'block', schedule: shared },
    ]);
});

test('custom list navigation leaves conditional and TLS panels selected', () => {
    const element = (key, selected) => ({
        dataset: { subtab: key },
        classList: { toggle() {} },
        setAttribute(name, value) { this[name] = String(value); },
        hidden: !selected,
    });
    const domains = element('domains', true);
    const named = element('named-lists', false);
    const tls = element('tls-fp-overview', true);
    const conditional = element('conditional-rules', true);
    const loaded = [];
    const { Filter } = loadControllers({
        addEventListener() {},
        querySelectorAll(selector) {
            if (selector === '#dns-custom-sub-nav > .sub-tab-btn') return [domains, named];
            if (selector === '#tab-custom .sub-tab-content') return [domains, named];
            return [domains, named, tls, conditional];
        },
    });
    const page = Object.assign(Object.create(Filter.prototype), {
        activeSubTab: 'domains',
        _invokeCustom: method => loaded.push(method),
    });

    page._switchSubTab('named-lists');

    assert.equal(domains.hidden, true);
    assert.equal(named.hidden, false);
    assert.equal(named.tabIndex, 0);
    assert.equal(tls.hidden, false);
    assert.equal(conditional.hidden, false);
    assert.deepEqual(loaded, ['_loadNamedLists']);
});

test('adding a custom domain shows a pending row until the router confirms it', async () => {
    const fields = {
        'domain-name': 'Example.org',
        'domain-list-type': 'blacklist',
        'domain-zone': '',
        'domain-comment': '',
    };
    const { Filter } = loadControllers({
        addEventListener() {},
        getElementById: id => ({ value: fields[id] }),
    });
    const confirmed = { domain_id: 'saved-id', domain: 'example.org', list_type: 'blacklist' };
    const rendered = [];
    let respond;
    const request = new Promise(resolve => { respond = resolve; });
    const page = Object.assign(Object.create(Filter.prototype), {
        API_BASE: '/admin/api/dns-filter',
        domains: [],
        elements: { domainModal: {} },
        _setSubmitting() {},
        _closeModal() {},
        _loadListCounts() {},
        _renderDomains() {
            rendered.push(this.pendingDomain?.domain || this.domains[0]?.domain_id);
        },
        _apiCall(url, options) {
            assert.equal(url, '/admin/api/dns-filter/domains');
            assert.equal(options.timeout, 180000);
            return request;
        },
    });

    const submission = page._handleDomainSubmit({ preventDefault() {} });
    assert.deepEqual(rendered, ['Example.org']);
    assert.equal(page.domains.length, 0);
    respond({ ok: true, json: async () => ({ domain: confirmed }) });
    await submission;
    assert.deepEqual(rendered, ['Example.org', 'saved-id']);
    assert.equal(page.domains[0], confirmed);
});

test('Child Safe creates an assignable copy and opens the assignment form', async () => {
    function element(tagName) {
        return {
            tagName,
            children: [],
            dataset: {},
            classList: { add() {} },
            setAttribute() {},
            appendChild(child) { this.children.push(child); },
            append(...children) { this.children.push(...children); },
            addEventListener(name, handler) { this[name] = handler; },
        };
    }
    const calls = [];
    const { Categories } = loadControllers({
        addEventListener() {},
        createElement: element,
    });
    const editor = new Categories({
        API_BASE: '/admin/api/dns-filter',
        elements: { policiesTbody: { dataset: { labelCreatePolicy: 'Create policy' } } },
        async _apiCall(url, options) {
            calls.push([options.method, url, JSON.parse(options.body)]);
            return { ok: true, json: async () => ({ policy: { policy_id: 'child-safe-copy' } }) };
        },
    });
    editor._loadPolicies = async () => calls.push('refresh');
    editor._openPolicyAssignmentModal = async id => calls.push(['assign', id]);

    const row = editor._createPolicyRow({
        name: 'Child Safe', policy_id: 'template_child_safe', is_template: true, safe_search: true,
    });
    const [create] = row.children[3].children[0].children;
    assert.equal(row.children[2].children.length, 0);
    assert.equal(row.children[3].children[0].children.length, 1);
    assert.equal(create.textContent, 'Create policy');
    await create.click();

    assert.deepEqual(calls, [
        ['POST', '/admin/api/dns-filter/policies/from-template', { template_id: 'template_child_safe' }],
        'refresh',
        ['assign', 'child-safe-copy'],
    ]);
});

test('an inactive DNS policy can be assigned to the child role', async () => {
    const target = { value: 'child' };
    const nodes = {
        'policy-assignment-policy-id': { value: 'child-safe-copy' },
        'policy-assignment-scope': { value: 'role' },
        'policy-assignment-role': target,
        'policy-assignment-replace': { checked: false },
    };
    const { Categories } = loadControllers({
        addEventListener() {},
        getElementById: id => (nodes[id] ??= {}),
    });
    const saved = [];
    const editor = new Categories({
        API_BASE: '/admin/api/dns-filter',
        elements: {},
        _setSubmitting() {},
        _closeModal() {},
        async _apiCall(url, options) {
            saved.push([url, JSON.parse(options.body)]);
            return { ok: true };
        },
    });
    editor.assignmentTargets = [];
    editor._updatePolicyAssignmentTarget = () => {};
    editor._selectedValues = () => [];
    editor._loadPolicies = async () => {};

    editor._updatePolicyAssignmentScope('role');
    assert.equal(nodes['policy-assignment-role-group'].hidden, false);
    assert.equal(target.required, true);
    await editor._handlePolicyAssignmentSubmit({ preventDefault() {}, target: {} });

    assert.deepEqual(saved, [['/admin/api/dns-filter/policy-assignments', {
        policy_id: 'child-safe-copy', scope: 'role', role: 'child',
        excluded_device_uuids: [], excluded_usernames: [],
    }]]);
});

test('replacing an assignment shows the existing policy and keeps offline exceptions', () => {
    const deviceList = {
        options: [],
        add(option) { this.options.push(option); },
        querySelectorAll() { return []; },
    };
    const current = { dataset: { labelCurrent: 'Current policy: {policy}' } };
    const nodes = {
        'policy-assignment-scope': { value: 'zone' },
        'policy-assignment-zone': { value: 'guest' },
        'policy-assignment-policy-id': { value: 'new' },
        'policy-assignment-current': current,
        'policy-assignment-existing': {},
        'policy-assignment-replace-option': {},
        'policy-assignment-replace': {},
        'policy-assignment-except-devices': deviceList,
        'policy-assignment-except-users': { ...deviceList, options: [] },
    };
    function Option(text, value) {
        Object.assign(this, { text, value, dataset: {} });
    }
    const { Categories } = loadControllers({
        addEventListener() {},
        getElementById: id => nodes[id],
    }, Option);
    const editor = new Categories({
        policies: [{ policy_id: 'old', name: 'Family' }],
    });
    editor.assignmentTargets = [{
        scope: 'zone', zone_id: 'guest', policy_id: 'old', excluded_device_uuids: ['offline'],
    }];
    editor._updatePolicyAssignmentTarget();

    assert.equal(current.textContent, 'Current policy: Family');
    assert.equal(nodes['policy-assignment-replace'].required, true);
    assert.equal(nodes['policy-assignment-replace'].checked, false);
    assert.deepEqual(deviceList.options.map(option => [option.value, option.selected]), [['offline', true]]);
});

test('a failed conditional device lookup keeps the saved device scope', async () => {
    const select = {
        options: [],
        replaceChildren(...options) { this.options = options; },
        add(option) { this.options.push(option); },
    };
    function Option(textContent, value, defaultSelected, selected) {
        Object.assign(this, { textContent, value, selected });
    }
    const { Conditional } = loadControllers({
        addEventListener() {},
        getElementById: () => select,
    }, Option);
    const editor = new Conditional({
        _t: (key, fallback) => fallback,
        _apiCall: async () => ({ ok: false }),
    });
    const loading = editor._populateConditionalDevices({ device_ids: ['offline_guest'] });

    assert.equal(select.options[0].selected, true);
    await loading;
    assert.deepEqual(select.options.filter(option => option.selected).map(option => option.value), ['offline_guest']);
    assert.equal(select.options[1].disabled, true);
});

test('switching between TLS and Connections pauses and resumes the selected TLS view', async () => {
    const { Filter, TLS, window } = loadControllers({ addEventListener() {}, querySelectorAll: () => [] });
    const calls = [];
    const tls = Object.assign(Object.create(TLS.prototype), {
        _activeSubTab: 'tls-fp-monitoring',
        _loadMonitoring: () => calls.push('refresh'),
        _startMonitoring: () => calls.push('start'),
        _stopMonitoring: () => calls.push('stop'),
    });
    window.tlsFingerprintManager = tls;
    const page = Object.assign(Object.create(Filter.prototype), {
        activeTab: 'tls-fp',
        _tabLoaded: { 'tls-fp': true },
    });
    await page._switchTab('connections', false);
    await page._switchTab('tls-fp', false);
    assert.deepEqual(calls, ['stop', 'refresh', 'start']);
});

test('Apply DNS rules sends the global apply only after confirmation', async () => {
    const label = { textContent: 'Zastosuj reguły DNS' };
    const busy = new Set(['hidden']);
    const spinner = { classList: { add: key => busy.add(key), remove: key => busy.delete(key) } };
    const button = {
        dataset: { confirmBody: 'Zastosować zapisane reguły DNS we wszystkich strefach?' },
        querySelector: selector => selector === '.btn-text' ? label : spinner,
    };
    let confirm = false;
    const { Filter } = loadControllers({
        addEventListener() {},
        getElementById: () => button,
    }, undefined, {
        DOMBuilder: {
            confirm: async (title, body, options) => {
                assert.equal(title, label.textContent);
                assert.equal(body, button.dataset.confirmBody);
                assert.equal(options.confirmText, label.textContent);
                return confirm;
            },
        },
    });
    const requests = [];
    const page = Object.assign(Object.create(Filter.prototype), {
        API_BASE: '/admin/api/dns-filter',
        _t: (key, fallback) => fallback,
        _apiCall: async (url, options) => {
            assert.equal(button.disabled, true);
            assert.equal(busy.has('hidden'), false);
            requests.push([url, options.method]);
            return { ok: true };
        },
        _invalidateSourcesCache() {},
    });

    await page._applyAllZones();
    assert.deepEqual(requests, []);

    confirm = true;
    await page._applyAllZones();
    assert.deepEqual(requests, [['/admin/api/dns-filter/apply-all', 'POST']]);
    assert.equal(button.disabled, false);
    assert.equal(busy.has('hidden'), true);
    assert.equal(label.textContent, 'Zastosuj reguły DNS');
});
