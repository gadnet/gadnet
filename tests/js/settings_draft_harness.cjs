'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync('router/api/static/js/admin-settings-page.js', 'utf8');
const save = source.slice(source.indexOf('    async function saveSection('), source.indexOf('    async function handleSaveSuccess('));
const render = source.slice(source.indexOf('    function renderCatalog('), source.indexOf('    /** Helper to handle system control POST requests */'));
const openHash = source.slice(source.indexOf('    function openTabFromHash('), source.indexOf('    function wireTabs('));
const powerOverlay = source.slice(
    source.indexOf('    const POWER_STATUS_POLL_INTERVAL_MS'),
    source.indexOf('    function showRestartingCountdown('),
);
const field = (key, initial, value = initial) => ({
    dataset: { fieldKey: key, savedValue: JSON.stringify(initial) }, value, disabled: false,
});
async function scenario(inputs, {fail = false, pause = null} = {}) {
    const requests = [], notices = [], successes = [], failures = [];
    const saveBtn = { disabled: false, textContent: 'Save' };
    const form = { querySelectorAll: selector => selector === '[data-field-key]' ? inputs : [...inputs, saveBtn] };
    const context = vm.createContext({
        readFieldValue: input => input.value, clearFieldError() {},
        tr: (key, fallback) => fallback, showToast: (...args) => notices.push(args),
        window: { confirm() { throw Error('unchanged forensic mode must not request consent'); } },
        mockOn: () => false, SECTION_URL_FOR: id => '/settings/' + id,
        putSection: async (url, body) => {
            requests.push({ url, body });
            assert(inputs.every(input => input.disabled));
            if (pause) await pause;
            if (fail) throw Error('conflict');
            return { changed: Object.keys(body.values) };
        },
        handleSaveSuccess: async (...args) => successes.push(args),
        handleSaveFailure: (...args) => failures.push(args),
    });
    vm.runInContext(save + '\nthis.save = saveSection;', context);
    const section = { id: 'privacy', fields: inputs.map(input => ({ key: input.dataset.fieldKey })) };
    const pending = context.save(section, form, saveBtn);
    return { requests, notices, successes, failures, pending, context, section, form, saveBtn };
}
async function powerScenario(replies, advance = 1000) {
    let timestamp = 0, index = 0;
    const callbacks = [];
    const elements = new Map([
        'overlay', 'overlay-title', 'overlay-message', 'spinner', 'fallback',
    ].map(key => ['system-power-' + key, {classList: {add() {}, remove() {}}}]));
    const context = vm.createContext({
        _powerCountdownTimer: null,
        Date: {now: () => timestamp},
        document: {getElementById: id => elements.get(id)},
        setInterval: callback => callbacks.push(callback),
        clearInterval() {},
        tr: (key, fallback) => fallback,
        showRestartingCountdown() { throw Error('unexpected reboot'); },
        async fetch() {
            const reply = replies[index++];
            if (reply instanceof Error) throw reply;
            return {ok: true, headers: {get: () => null}, json: async () => reply};
        },
    });
    vm.runInContext(powerOverlay + "\nshowSavingOverlay('shutdown');", context);
    for (let i = 0; i < Math.max(replies.length, 1); i++) {
        timestamp += advance;
        await callbacks[1]();
    }
    return elements.get('system-power-overlay-title').textContent;
}
(async () => {
    assert.equal(
        await powerScenario([{phase: 'flushing'}, new Error('network outage')]),
        'Power action status unavailable',
    );
    assert.equal(await powerScenario([], 71000), 'Power action status unavailable');
    assert.equal(
        await powerScenario([{aborted: true, reason: 'Command denied'}]),
        'System action failed to execute.',
    );
    assert.equal(
        await powerScenario([{ready_to_power_off: true}]),
        'Settings saved — shutdown requested',
    );
    const unchanged = await scenario([field('SNI_MODE', 'monitor')]);
    await unchanged.pending;
    assert.equal(unchanged.requests.length, 0);

    const fields = [field('SNI_MODE', 'monitor'), field('TRAFFIC_ACCT_PRESET', 'forensic'), field('TRAFFIC_ACCT_RETENTION_HOURS', 24, 48)];
    const edited = await scenario(fields);
    await edited.pending;
    assert.equal(JSON.stringify(edited.requests[0].body), JSON.stringify({
        values: { TRAFFIC_ACCT_RETENTION_HOURS: 48 },
        expected_values: { TRAFFIC_ACCT_RETENTION_HOURS: 24 },
    }));
    assert(fields.every(input => !input.disabled));

    const draft = field('SNI_MODE', 'off', 'hide');
    const failed = await scenario([draft], {fail: true});
    await failed.pending;
    assert.equal(failed.failures.length, 1);
    assert.equal(draft.value, 'hide');
    assert.equal(draft.dataset.savedValue, '"off"');
    assert.equal(draft.disabled, false);

    let finish;
    const saving = await scenario([field('SNI_MODE', 'off', 'hide')], {pause: new Promise(resolve => { finish = resolve; })});
    await saving.context.save(saving.section, saving.form, saving.saveBtn);
    assert.equal(saving.requests.length, 1, 'duplicate submit while saving');
    finish(); await saving.pending;

    const oldDraft = {
        id: 'settings-section-privacy',
        querySelectorAll: () => [field('SNI_MODE', 'off', 'monitor')], querySelector: () => null,
    };
    const oldClean = {
        id: 'settings-section-interface',
        querySelectorAll: () => [field('UI_LANGUAGE', 'en')], querySelector: () => null,
    };
    const host = {
        cards: [oldDraft, oldClean],
        querySelectorAll() { return this.cards; },
        set textContent(_) { this.cards = []; },
        appendChild(card) { this.cards.push(card); },
    };
    const context = vm.createContext({
        restoreRestartBanner() {}, catalogHosts: () => [host],
        readFieldValue: input => input.value, hostForTab: () => host,
        renderSection: section => ({ id: 'settings-section-' + section.id }),
        window: { location: { hash: '' } },
    });
    vm.runInContext(render + '\nthis.render = renderCatalog;', context);
    context.render(host, { sections: [{ id: 'privacy' }, { id: 'interface' }] });
    assert.equal(host.cards[0], oldDraft, 'revalidation must preserve the draft');
    assert.notEqual(host.cards[1], oldClean, 'clean sections should refresh');

    const navigation = [];
    const securityHost = {
        cards: [],
        querySelectorAll() { return this.cards; },
        set textContent(_) { this.cards = []; },
        appendChild(card) { this.cards.push(card); },
    };
    const key = 'security_rate_limits';
    const hash = '#settings-section-' + key;
    const links = vm.createContext({
        restoreRestartBanner() {},
        catalogHosts: () => [host, securityHost],
        hostForTab: tab => tab === 'security' ? securityHost : host,
        renderSection: section => ({
            id: 'settings-section-' + section.id,
            closest: selector => selector === '.settings-tab-panel' ? {id: 'settings-tab-' + section.tab} : null,
            scrollIntoView: options => navigation.push(options.block),
        }),
        readFieldValue: input => input.value,
        window: {location: {hash}},
        document: {getElementById: id => securityHost.cards.find(card => card.id === id)},
        tabButtons: () => [{}],
        tabNames: () => ['general', 'security'],
        switchTab: (tab, options) => navigation.push(tab, options.updateHash),
    });
    host.textContent = '';
    vm.runInContext(openHash + render + '\nthis.open = openTabFromHash; this.render = renderCatalog;', links);
    assert.equal(links.open(), false, 'schema card does not exist until the catalog loads');
    links.render(host, {sections: [{id: key, tab: 'security'}]});
    assert.deepEqual(navigation, ['security', false, 'start']);

    const updateCard = {scrollIntoView: () => navigation.push('card')};
    links.window.location.hash = '#updates-install-btn';
    for (const [visible, disabled, expected] of [
        [true, false, ['control', 'focus']],
        [true, true, ['control']],
        [false, false, ['card']],
    ]) {
        navigation.length = 0;
        links.document.getElementById = id => {
            assert.equal(id, 'updates-install-btn');
            return {
                tagName: 'BUTTON',
                closest: selector => selector === '#settings-system-updates'
                    ? updateCard : {id: 'settings-tab-general'},
                getClientRects: () => visible ? [{}] : [],
                scrollIntoView: () => navigation.push('control'),
                matches: selector => selector.startsWith('button') || disabled,
                focus: options => {
                    assert.equal(options.preventScroll, true);
                    navigation.push('focus');
                },
            };
        };
        assert.equal(links.open(), true);
        assert.deepEqual(navigation, ['general', false, ...expected]);
    }
    const deferredStart = source.indexOf('        const linkedControl = window.location.hash;');
    const deferredLink = source.slice(deferredStart, source.indexOf('\n    }', deferredStart));
    for (const focusMoved of [false, true]) {
        navigation.length = 0;
        const body = {};
        const doc = {body, activeElement: body, getElementById: () => ({getClientRects: () => [{}]})};
        vm.runInNewContext(deferredLink, {
            document: doc,
            window: {location: {hash: '#updates-install-btn'}},
            section: {isConnected: true, contains: () => true},
            refreshUpdatesPanel: async () => {
                if (focusMoved) doc.activeElement = {};
            },
            openTabFromHash: () => navigation.push('reopen'),
        });
        await Promise.resolve();
        assert.deepEqual(navigation, focusMoved ? [] : ['reopen']);
    }
    console.log('Settings drafts, power status and catalog navigation: 15 scenarios passed.');
})().catch(error => { console.error(error); process.exitCode = 1; });
