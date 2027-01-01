const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
let JSDOM;
try { ({ JSDOM } = require('jsdom')); }
catch { ({ JSDOM } = require(path.resolve(__dirname, '../../../gadnet-browser/node_modules/jsdom'))); }
const root = path.resolve(__dirname, '../..');
const template = fs.readFileSync(path.join(root, 'router/api/templates/push_protection.html'), 'utf8');
const html = template.match(/<form id="notification-message-form"[\s\S]*?<\/form>/)[0]
    .replace(/\{\{[\s\S]*?\}\}/g, 'Text');
const script = fs.readFileSync(path.join(root, 'router/api/static/js/push-protection.js'), 'utf8')
    .replace('if (window.registerPageBootstrap) {', 'window.wireMessageTest = wireControls; if (window.registerPageBootstrap) {');
const tick = () => new Promise(resolve => setImmediate(resolve));
function setup() {
    const dom = new JSDOM(html, { url: 'https://admin.gadnet/', runScripts: 'outside-only' });
    const { window } = dom;
    const calls = [];
    let complete;
    window.registerPageBootstrap = () => {};
    window.APIClient = { post(endpoint, data) {
        calls.push({ endpoint, data });
        return new Promise(resolve => { complete = resolve; });
    } };
    window.eval(script);
    window.wireMessageTest();
    const form = window.document.getElementById('notification-message-form');
    return { dom, window, calls, form, button: form.querySelector('button[type="submit"]'),
        finish: () => complete({ enqueued: 1 }),
        set(id, value) {
            const field = window.document.getElementById('notification-' + id);
            field.value = value;
            field.dispatchEvent(new window.Event('input', { bubbles: true }));
        },
        submit() { form.dispatchEvent(new window.Event('submit', { cancelable: true })); }
    };
}

test('requires a recipient, title and meaningful message before any request', () => {
    const c = setup();
    assert.equal(c.button.disabled, true);
    c.set('title', 'Title'); c.set('body', 'Message'); c.submit();
    assert.equal(c.calls.length, 0);
    c.set('recipient', 'admins');
    assert.equal(c.button.disabled, false);
    for (const id of ['title', 'body']) {
        for (const value of ['', '  \n  ']) {
            c.set(id, value); c.submit();
            assert.equal(c.button.disabled, true);
            assert.equal(c.calls.length, 0);
        }
        c.set(id, 'Text');
    }
    c.set('recipient', '');
    assert.equal(c.button.disabled, true);
    c.dom.window.close();
});

test('prevents duplicate requests and stays disabled after successful reset', async () => {
    const c = setup();
    c.set('recipient', 'admins'); c.set('title', ' Title '); c.set('body', ' Message ');
    c.submit(); c.submit();
    assert.equal(c.calls.length, 1);
    assert.equal(c.calls[0].data.audience, 'admins');
    assert.equal(c.calls[0].data.title, 'Title');
    assert.equal(c.calls[0].data.body, 'Message');
    assert.equal(c.button.disabled, true);
    c.finish(); await tick();
    assert.equal(c.button.disabled, true);
    assert.equal(c.form.checkValidity(), false);
    c.dom.window.close();
});
