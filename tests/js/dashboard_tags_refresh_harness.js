'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const root = path.resolve(__dirname, '../..');
global.window = global;
global.requestAnimationFrame = fn => fn();
global.DebugLogger = { error() {} };
global.Toast = { success() {}, error() {} };
global.extractError = error => error;

class Element {
    constructor(tag, attrs = {}, text = '') {
        Object.assign(this, attrs);
        this.tag = tag;
        this.textContent = text;
        this.children = [];
        this.events = {};
        this.classList = { add() {}, remove() {}, contains: c => (this.className || '').split(' ').includes(c) };
    }
    appendChild(child) { this.children.push(child); return child; }
    set innerHTML(value) { this.children = []; }
    setAttribute(key, value) { this[key] = value; }
    addEventListener(event, callback) { this.events[event] = callback; }
    querySelectorAll(selector) {
        return this.children.flatMap(child => [
            ...(selector === 'button' ? child.tag === 'button' : child.classList.contains('tag-badge')) ? [child] : [],
            ...child.querySelectorAll(selector)
        ]);
    }
    querySelector(selector) { return this.querySelectorAll(selector)[0]; }
    focus() {}
    remove() {}
}
global.DOMBuilder = { createElement: (...args) => new Element(...args) };
global.document = { activeElement: null, body: new Element('body') };
require(path.join(root, 'router/api/static/js/devices-actions.js'));

(async () => {
    let resolveSave;
    let calls = 0;
    let state = [];
    let invalidations = 0;
    const definitions = ['laptop', 'critical'].map(value => ({ value, label: value }));
    const host = {
        API_BASE: '/admin/api', getDevice: () => ({ device_uuid: 'device-id' }),
        invalidateDeviceCaches() { invalidations++; },
        updateDeviceTags(mac, tags) { state = [...tags]; },
        loadDevices() {},
        apiCall() { calls++; return new Promise(resolve => { resolveSave = resolve; }); }
    };
    const actions = new DevicesActions(host);
    const modal = actions.createTagsManagerModal('mac', [], definitions, 'device-id');
    const add = modal.querySelectorAll('button').find(button => button.className === 'tag-badge tag-badge-addable');
    const pending = add.events.click();
    assert.equal(modal['aria-busy'], 'true');
    assert.equal(add.disabled, true);
    await add.events.click();
    assert.equal(calls, 1, 'double click must not duplicate a pending save');
    assert.deepEqual(state, [], 'do not claim an unacknowledged save');
    resolveSave({ ok: true, json: async () => ({ data: { tags: ['laptop', 'critical'] } }) });
    await pending;
    assert.deepEqual(state, ['laptop', 'critical'], 'table gets the authoritative tags immediately');
    assert.equal(invalidations, 1);
    assert.equal(modal.querySelectorAll('button').filter(b => b.className === 'tag-badge tag-badge-removable').length, 2);
    assert.equal(modal['aria-busy'], 'false');

    global.APIClient = { get: async endpoint => endpoint === '/config/device-tags' ? { tags: definitions } : { tags: ['critical'] } };
    await actions.manageTags('mac', []);
    assert.deepEqual(state, ['critical']);

    require(path.join(root, 'router/api/static/js/admin-dashboard.js'));
    global.getComputedStyle = () => ({ getPropertyValue: name => name === '--bento-col-span' ? '1' : '' });
    const cards = [400, 100, 150, 80].map((height, i) => ({
        classList: { contains: name => name === 'bento-card' },
        dataset: { technical: String(i === 3) }, style: {},
        getBoundingClientRect: () => ({ height })
    }));
    const manager = Object.create(BentoCardManager.prototype);
    manager.gridElement = { children: cards, offsetParent: {}, style: {}, classList: { add() {}, remove() {} } };
    manager._masonryInit = true;
    manager._readGridMetrics = () => ({ colCount: 3, colWidth: 200, contentWidth: 640, gap: 20, padLeft: 0, padTop: 0, padBottom: 0 });
    manager._applyMasonry();
    assert.equal(cards[3].style.top, '420px', 'technical card follows logical order regardless of overview heights');
    assert.equal(cards[3].style.left, '0px');
    assert.equal(manager.gridElement.style.height, '500px');
    console.log('PASS: pending save, duplicate click, immediate tags, fresh reopen, integrated masonry');
})().catch(error => { console.error(error); process.exitCode = 1; });
