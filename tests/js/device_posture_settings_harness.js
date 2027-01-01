'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.parent = null; this.handlers = {}; }
    get isConnected() { return this.tag === 'body' || !!this.parent?.isConnected; }
    append(...nodes) { for (const node of nodes) { node.parent = this; this.children.push(node); } }
    setAttribute(name, value) { this[name] = value; }
    addEventListener(name, fn) { this.handlers[name] = fn; }
    remove() { if (this.parent) this.parent.children = this.parent.children.filter(c => c !== this); this.parent = null; }
    showModal() { this.open = true; }
    close() { this.open = false; this.handlers.close?.(); }
    set innerHTML(_value) { throw new Error('Settings must use safe text/DOM methods'); }
}
const walk = element => [element, ...element.children.flatMap(walk)];
function page(api) {
    const document = {body: new Element('body'), createElement: tag => new Element(tag)};
    const window = {APIClient: api, t: (_key, fallback) => fallback};
    const source = fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/device-posture-settings.js'), 'utf8');
    vm.runInNewContext(source, {window, document, encodeURIComponent});
    return {window, document};
}

test('user switch saves only this scope and safely renders its label', async () => {
    const changes = [];
    const {window, document} = page({get: async () => ({required: false}), put: async (...args) => changes.push(args)});
    await window.GadnetPostureSettings.open('user', 'kid', '<script>unsafe</script>');
    const nodes = walk(document.body);
    assert.ok(nodes.find(n => n.tag === 'h2').textContent.includes('<script>'));
    const checkbox = nodes.find(n => n.type === 'checkbox');
    assert.equal(checkbox.checked, false); assert.equal(checkbox.disabled, false);
    checkbox.checked = true;
    await nodes.find(n => n.tag === 'button' && n.textContent === 'Save').onclick();
    assert.equal(changes[0][0], '/browser/posture/requirements/user/kid');
    assert.equal(changes[0][1].required, true);
    assert.equal(document.body.children.length, 0);
});

test('failed load cannot present an enabled default or an available save', async () => {
    const {window, document} = page({get: async () => { throw Error('offline'); }});
    await window.GadnetPostureSettings.open('device', 'aa:00:00:00:00:01', 'Laptop');
    const nodes = walk(document.body);
    assert.equal(nodes.find(n => n.type === 'checkbox').disabled, true);
    assert.equal(nodes.find(n => n.tag === 'button' && n.textContent === 'Save').disabled, true);
    assert.ok(nodes.some(n => n.role === 'status' && n.textContent.includes('Could not load')));
});
