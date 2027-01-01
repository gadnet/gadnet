const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
    constructor(tag) { this.tag = tag; this.children = []; this.listeners = {}; }
    set textContent(text) { this.text = String(text); this.children = []; }
    get textContent() { return this.text || this.children.map(child => child.textContent).join(''); }
    appendChild(child) { this.children.push(child); }
    append(...children) { this.children.push(...children); }
    get lastElementChild() { return this.children.at(-1); }
    setAttribute(name, value) { this[name] = value; }
    addEventListener(event, callback) { this.listeners[event] = callback; }
}

const source = fs.readFileSync('router/api/static/js/admin-settings-page.js', 'utf8');
const format = source.slice(source.indexOf('    function _mtFmtTime('), source.indexOf('    function _mtFmtBytes('));
const render = source.slice(source.indexOf('    function renderBackupRow('), source.indexOf('    function renderMaintenance('));
const context = vm.createContext({
    document: { createElement: tag => new Element(tag) },
    tr: (_key, fallback) => fallback,
    _mtRow: (list, label) => {
        const dt = new Element('dt'); dt.textContent = label;
        list.append(dt, new Element('dd'));
    },
    Date,
});
vm.runInContext(format + render + '\nglobalThis.render = renderBackupRow;', context);

function row(backups) {
    const list = new Element('dl');
    context.render(list, backups, false);
    return list.lastElementChild;
}

const at = Date.parse('2026-10-26T01:46:53Z') / 1000;
let value = row({ nightly: { ok: true, at, detail: '<backup complete>' } });
assert(value.children[0].className.includes('is-ok'));
assert.equal(value.children[1].tag, 'time');
assert.equal(value.children[1].dateTime, '2026-10-26T01:46:53.000Z');
assert.equal(value.children[1].textContent, new Date(at * 1000).toLocaleString());
assert.equal(value.children[1].title, 'Last backup');
assert.equal(value.children[2].tag, 'details');
assert(value.children[2].textContent.includes('<backup complete>'));

value = row({ running: true, nightly: { ok: true, at } });
assert(value.children[0].className.includes('is-running'));
assert.equal(value.children[0]['aria-label'], 'Backup in progress…');
assert.equal(value.children[1].dateTime, '2026-10-26T01:46:53.000Z');

value = row({ run_error: 'Interrupted', nightly: { ok: true, at } });
assert(value.children[0].className.includes('is-failed'));
assert.equal(value.children[0]['aria-label'], 'Failed');

for (const nightly of [undefined, { ok: true, at: 0 }, { ok: true, at: 'bad' }]) {
    value = row({ nightly });
    assert.equal(value.children[1].textContent, 'Not reported');
    assert.equal(value.children[1].dateTime, undefined);
}
console.log('Maintenance backup: visible completion time, local formatting, cron progress and missing timestamp passed.');
