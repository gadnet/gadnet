'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const push = fs.readFileSync('router/api/static/js/push-protection.js', 'utf8');
const sni = fs.readFileSync('router/api/static/js/admin-sni-mode.js', 'utf8');
const cut = (source, start, end) => source.slice(source.indexOf(start), source.indexOf(end, source.indexOf(start)));

async function pushScenario(alerts) {
    const key = alerts ? 'ADMIN_ALERT_TEST' : 'BROWSER_PUSH_ENABLED';
    const initial = alerts ? 'info' : false;
    const chosen = alerts ? 'off' : true;
    const input = { dataset: { fieldKey: key, initial: alerts ? initial : JSON.stringify(initial) }, value: chosen, disabled: false };
    const button = { disabled: false };
    const form = {
        querySelector: () => button,
        querySelectorAll: selector => selector === 'input, select, textarea, button' ? [input, button] : [input],
    };
    const sent = [], feedback = [];
    const context = vm.createContext({
        window: { GadnetSettingsFields: { readValue: control => control.value } },
        document: { getElementById: () => null },
        SETTINGS_URL: '/settings/notifications', ALERTS_URL: '/settings/alerts',
        readCsrfCookie: () => 'csrf', freshCsrfToken: async () => 'csrf',
        fetch: async (url, options) => {
            assert(input.disabled && button.disabled, 'controls must be frozen during the write');
            sent.push({url, body: JSON.parse(options.body)});
            return {status: 409, ok: false, json: async () => ({detail: 'stale edit'})};
        },
        _: (key, fallback) => fallback,
        settingsStatus: (...args) => feedback.push(args),
        alertsStatus: (...args) => feedback.push(args),
        alertRowValue: row => row.value,
        loadNotificationSettings() { throw Error('a conflict must not replace a draft'); },
        loadAlertSettings() { throw Error('a conflict must not replace a draft'); },
        loadNativeDevices() {},
    });
    const script = cut(push, 'async function putNotificationSettings(', 'function settingsStatus(')
        + cut(push, 'function lockSettingsForm(', 'async function loadNotificationSettings(')
        + cut(push, 'async function saveNotificationSettings(', '// Admin alerts:')
        + cut(push, 'async function saveAlertSettings(', '// Remaining-characters');
    vm.runInContext(script + '\nthis.save = ' + (alerts ? 'saveAlertSettings' : 'saveNotificationSettings') + ';', context);
    await context.save(form);
    assert.equal(sent.length, 1);
    assert.deepEqual(sent[0].body, {values: {[key]: chosen}, expected_values: {[key]: initial}});
    assert.equal(input.value, chosen);
    assert.equal(input.disabled, false);
    assert.equal(button.disabled, false);
    assert.equal(feedback.at(-1)[1], true, 'conflict must be visible');
}

async function sniScenario() {
    const chosen = {value: 'hide', disabled: false};
    const save = {disabled: false};
    const feedback = {textContent: ''};
    const sent = [];
    const context = vm.createContext({
        saving: false, statusInFlight: false, loadedMode: 'monitor',
        ALLOWED_MODES: new Set(['off', 'monitor', 'hide']),
        document: {querySelector: () => chosen, querySelectorAll: () => [chosen]},
        feedback, $: () => save, _: (key, fallback) => fallback,
        apiBase: '/admin/api/sni-mode', mockOn: () => false,
        window: {APIClient: {put: async (url, body) => {
            sent.push({url, body});
            assert(chosen.disabled);
            throw Object.assign(Error('conflict'), {status: 409});
        }}},
    });
    vm.runInContext(cut(sni, '    async function _onSubmit(', '    function init(') + '\nthis.submit = _onSubmit;', context);
    await context.submit({preventDefault() {}});
    assert.equal(JSON.stringify(sent[0].body), JSON.stringify({mode: 'hide', expected_mode: 'monitor'}));
    assert.equal(chosen.value, 'hide');
    assert.equal(chosen.disabled, false);
    assert.equal(save.disabled, false);
    assert.match(feedback.textContent, /changed in another page/);
}

(async () => {
    await pushScenario(false);
    await pushScenario(true);
    await sniScenario();
    console.log('Shared editors: notifications, alert levels and SNI reject stale saves while preserving drafts.');
})().catch(error => {console.error(error); process.exitCode = 1;});
