'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

function fixture() {
    const source = fs.readFileSync(path.join(__dirname, '../../router/api/static/js/internet-access.js'), 'utf8').replace(/\r\n/g, '\n');
    const nodes = new Map();
    const $ = (id) => {
        if (!nodes.has(id)) nodes.set(id, {
            value: '', checked: false, disabled: false, hidden: false, dataset: {},
            classList: { add() {}, remove() {}, toggle() {} },
            close() { this.closed = true; }
        });
        return nodes.get(id);
    };
    const radios = ['allowlist', 'games_vod', 'allow_all', 'block_all'].map((value) => ({ value, checked: value === 'games_vod' }));
    const calls = [];
    const invalidated = [];
    let selectedProfiles = [];
    let selectedServices = ['netflix'];
    const serviceRows = [
        { dataset: { search: 'xbox game pass' }, checked: false },
        { dataset: { search: 'netflix' }, checked: true },
    ];
    let applied = true;
    let schedule = null;
    const context = vm.createContext({
        $, state: { editingRule: null },
        window: { InstantCache: { invalidate: key => invalidated.push(key) } },
        document: {
            querySelector(selector) {
                if (selector.endsWith(':checked')) return radios.find((r) => r.checked);
                return radios.find((r) => selector.includes(`value="${r.value}"`));
            },
            querySelectorAll(selector) {
                if (selector.includes('.inet-service-option')) return serviceRows;
                return (selector.startsWith('#inet-rule-services') ? selectedServices : selectedProfiles).map((value) => ({ value }));
            }
        },
        targetOptions: () => [['first', 'First device'], ['second', 'Second device']],
        fillSelect(node, options, selected) { node.value = selected || options[0][0]; },
        t: (_key, fallback) => fallback,
        api: async (method, route, body) => { calls.push({ method, route, body }); return { applied }; },
        readSchedule: () => schedule,
        refreshAll: async () => {},
        toast: () => {},
        switchTab: () => {},
        errorText: (error) => error.message,
    });
    for (const [start, end] of [
        ['    function syncRuleModal()', '    function renderProfilePicker'],
        ['    function filterServices()', '    function renderServicePicker'],
        ['    function invalidateCache()', '    async function loadPolicy()'],
        ['    async function saveRule(event)', '    // ------------------------------------------------------------------\n    // Profiles'],
    ]) {
        const offset = source.indexOf(start);
        const finish = source.indexOf(end, offset);
        assert.ok(offset >= 0 && finish > offset);
        vm.runInContext(source.slice(offset, finish), context);
    }
    vm.runInContext(source.match(/const CACHE_KEY = [^;]+;/)[0], context);
    $('inet-rule-scope').value = 'device';
    $('inet-rule-target').value = 'second';
    $('inet-rule-target').dataset.scope = 'device';
    $('inet-rule-enabled').checked = true;
    return { $, context, calls, invalidated, radios, serviceRows,
        profiles(value) { selectedProfiles = value; },
        services(value) { selectedServices = value; },
        applied(value) { applied = value; },
        schedule(value) { schedule = value; },
        async save() { await context.saveRule({ preventDefault() {} }); }
    };
}

test('Games/VOD preserves selected device and its schedule', () => {
    const f = fixture();
    f.$('inet-rule-scheduled').checked = true;
    f.$('inet-rule-enabled').checked = false;
    f.context.syncRuleModal();
    assert.equal(f.$('inet-rule-target').value, 'second');
    assert.equal(f.$('inet-rule-profiles-group').hidden, false);
    assert.equal(f.$('inet-rule-scheduled').disabled, false);
    assert.equal(f.$('inet-rule-scheduled').checked, true);
    assert.equal(f.$('inet-rule-schedule-fields').hidden, false);
    assert.match(f.$('inet-rule-scheduled-hint').textContent, /all internet access.*blocked/);
    assert.equal(f.$('inet-rule-enabled').checked, true);
});

test('Games/VOD is unavailable for person, role and zone scopes', () => {
    for (const scope of ['user', 'role', 'zone']) {
        const f = fixture();
        f.$('inet-rule-scope').value = scope;
        f.context.syncRuleModal();
        assert.equal(f.$('inet-games-vod-option').hidden, true);
        assert.equal(f.radios.find((r) => r.value === 'allowlist').checked, true);
        assert.equal(f.radios.find((r) => r.value === 'games_vod').disabled, true);
    }
});

test('Saving Games/VOD needs no manual profiles and sends the selected services', async () => {
    const f = fixture();
    await f.save();
    assert.equal(f.calls.length, 1);
    assert.equal(f.calls[0].body.mode, 'games_vod');
    assert.equal(f.calls[0].body.target, 'second');
    assert.deepEqual(Array.from(f.calls[0].body.profiles), []);
    assert.deepEqual(Array.from(f.calls[0].body.services), ['netflix']);
    assert.equal(f.$('inet-rule-modal').closed, true);
    assert.deepEqual(f.invalidated, ['internet-access:policy']);
});

test('An empty service selection cannot be saved', async () => {
    const f = fixture();
    f.profiles([]);
    f.services([]);
    await f.save();
    assert.equal(f.calls.length, 0);
    assert.match(f.$('inet-rule-error').textContent, /at least one service/);
});

test('Legacy custom profiles remain usable with no catalog selection', async () => {
    const f = fixture();
    f.profiles(['0123456789abcdef']);
    f.services([]);
    await f.save();
    assert.equal(f.calls.length, 1);
    assert.deepEqual(Array.from(f.calls[0].body.profiles), ['0123456789abcdef']);
});

test('Searching services preserves checked services hidden by the filter', () => {
    const f = fixture();
    f.$('inet-service-search').value = 'Xbox';
    f.context.filterServices();
    assert.equal(f.serviceRows[0].hidden, false);
    assert.equal(f.serviceRows[1].hidden, true);
    assert.equal(f.serviceRows[1].checked, true);
});

test('Failed firewall application stays visible as pending', async () => {
    const f = fixture();
    f.applied(false);
    await f.save();
    assert.equal(f.$('inet-rule-modal').closed, undefined);
    assert.match(f.$('inet-rule-error').textContent, /not applied yet/);
    assert.equal(f.$('btn-save-inet-rule').disabled, false);
});

test('Saving selected Xbox, Steam and Netflix keeps days, ranges and timezone', async () => {
    const f = fixture();
    const schedule = {timezone:'Europe/Warsaw',monday:[{start:'16:00',end:'18:00'}],saturday:[{start:'10:00',end:'12:00'},{start:'16:00',end:'18:00'}]};
    f.services(['xbox','steam','netflix']);
    f.schedule(schedule);
    await f.save();
    assert.deepEqual(Array.from(f.calls[0].body.services), ['xbox','steam','netflix']);
    assert.deepEqual(f.calls[0].body.schedule, schedule);
});
