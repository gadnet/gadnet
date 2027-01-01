const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class Element {
    constructor(tag) {
        this.tag = tag;
        this.children = [];
        this.listeners = {};
        this.classList = { toggle() {} };
        this.isConnected = true;
    }
    set textContent(text) { this.text = text; this.children = []; }
    get textContent() { return this.text || ''; }
    appendChild(child) { this.children.push(child); }
    append(...children) { this.children.push(...children); }
    get lastElementChild() { return this.children.at(-1); }
    setAttribute(name, value) { this[name] = value; }
    removeAttribute(name) { delete this[name]; }
    addEventListener(event, callback) { this.listeners[event] = callback; }
    querySelector() { return null; }
    focus() {}
    showModal() { this.open = true; }
    close() { this.open = false; }

    find(predicate) {
        for (const child of this.children) {
            if (predicate(child)) return child;
            const match = child.find(predicate);
            if (match) return match;
        }
    }
}

const source = fs.readFileSync('router/api/static/js/admin-settings-page.js', 'utf8');
const start = source.indexOf('    function _mtFmtTime(');
const end = source.indexOf('    async function init()', start);
const host = new Element('div');
const body = new Element('body');
const posts = [];
const timers = [];
const requests = [];
const tick = () => new Promise(resolve => setImmediate(resolve));
let backups = { nightly: { ok: false, at: 1, detail: '<last error>' } };
const context = vm.createContext({
    document: { createElement: tag => new Element(tag), getElementById: () => host, body },
    window: { APIClient: { post: async (path) => {
        posts.push(path);
        backups = { ...backups, running: true, progress: { running: true, phase: 'logs', completed: 2, total: 8 } };
    } } },
    tr: (_key, fallback) => fallback,
    mockOn: () => false,
    apiGet: async path => {
        requests.push(path);
        return path === '/maintenance/status' ? { backups } : backups;
    },
    setTimeout: (callback) => { timers.push(callback); return timers.length; },
    clearTimeout() {},
    Date,
});
vm.runInContext(source.slice(start, end) + '\nglobalThis.refresh = wireMaintenance;', context);
const findButton = () => host.find(el => el.tag === 'button');
const statusIcon = () => host.find(el => el.role === 'img');

(async () => {
    await context.refresh();
    assert.equal(findButton().textContent, 'Create backup');
    assert.equal(statusIcon()['aria-label'], 'Failed');
    await findButton().listeners.click();
    await tick();
    assert.deepEqual(posts, ['/maintenance/backup/run']);
    assert.equal(findButton().textContent, 'Show progress');
    assert.equal(statusIcon()['aria-label'], 'Backup in progress…');
    const dialog = body.find(el => el.tag === 'dialog');
    const progress = dialog.find(el => el.tag === 'progress');
    assert.equal(dialog.open, true);
    assert.equal(progress.value, 2);
    assert.equal(progress.max, 8);
    dialog.find(el => el.tag === 'button').listeners.click();
    assert.equal(dialog.open, false);
    assert.equal(timers.length, 1);
    backups = { nightly: { ok: true, at: 2 } };
    await timers.pop()();
    await tick();
    assert.equal(requests.filter(path => path === '/maintenance/backup/status').length, 2);
    assert.equal(dialog.find(el => el.role === 'status').textContent, 'Backup complete');
    assert.equal(statusIcon()['aria-label'], 'OK');
    assert.equal(findButton().textContent, 'Create backup');
    console.log('Maintenance backup: request, running state, polling and recovery passed.');
})().catch((error) => { console.error(error); process.exitCode = 1; });
