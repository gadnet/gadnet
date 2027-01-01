'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { test } = require('node:test');

function fixture(dialogCount) {
    class Element {
        constructor(tag) { this.tagName = tag; this.children = []; this.listeners = {}; this.className = ''; }
        setAttribute() {}
        appendChild(child) { child.parentNode = this; this.children.push(child); return child; }
        append(...children) { children.forEach(child => this.appendChild(child)); }
        addEventListener(type, fn) { this.listeners[type] = fn; }
        remove() { this.parentNode.children = this.parentNode.children.filter(child => child !== this); }
        focus() {}
        classList = { add() {} };
    }
    const body = new Element('body');
    const dialogs = Array.from({ length: dialogCount }, () => new Element('dialog'));
    const listeners = {};
    const context = {
        window: {},
        document: {
            body,
            createElement: tag => new Element(tag),
            querySelectorAll: selector => selector === 'dialog[open]' ? dialogs : [],
            addEventListener: (type, fn) => { listeners[type] = fn; },
            removeEventListener: type => { delete listeners[type]; }
        },
        setTimeout: callback => queueMicrotask(callback)
    };
    vm.createContext(context);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '../../router/api/static/js/dom-builder.js'), 'utf8'), context);
    const find = (root, className) => {
        if (root.className.split(' ').includes(className)) return root;
        return root.children.map(child => find(child, className)).find(Boolean);
    };
    return { body, dialogs, listeners, confirm: (...args) => context.window.DOMBuilder.confirm(...args), find };
}

test('confirmation remains interactive inside the topmost open native dialog', async () => {
    const page = fixture(2);
    const pending = page.confirm('Disconnect', 'Disconnect this browser?');
    const overlay = page.find(page.dialogs[1], 'confirm-dialog-overlay');
    assert.ok(overlay, 'a body-mounted overlay would be inert behind the native dialog');
    assert.equal(page.body.children.length, 0);
    page.find(overlay, 'confirm-ok').listeners.click();
    assert.equal(await pending, true);
    assert.equal(page.dialogs[1].children.length, 0);
});

test('Escape cancels only the confirmation and suppresses native dialog dismissal', async () => {
    const page = fixture(1);
    const pending = page.confirm('Move device', 'Move this device?');
    let prevented = false;
    let stopped = false;
    page.listeners.keydown({ key: 'Escape', preventDefault() { prevented = true; }, stopPropagation() { stopped = true; } });
    assert.equal(await pending, false);
    assert.equal(prevented, true);
    assert.equal(stopped, true);
    assert.equal(page.dialogs[0].children.length, 0);
    assert.equal(page.listeners.keydown, undefined);
});

test('ordinary page confirmations still mount on body and cancel normally', async () => {
    const page = fixture(0);
    const pending = page.confirm('Disable', 'Disable this user?');
    const overlay = page.find(page.body, 'confirm-dialog-overlay');
    assert.ok(overlay);
    page.find(overlay, 'confirm-cancel').listeners.click();
    assert.equal(await pending, false);
    assert.equal(page.body.children.length, 0);
});
