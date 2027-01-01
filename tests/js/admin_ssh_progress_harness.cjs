'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');

const deferred = () => {
    let resolve, reject;
    const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
    return { promise, resolve, reject };
};
const flush = () => new Promise(resolve => setImmediate(resolve));
const pair = { publicLine: 'ssh-ed25519 test', privateKey: 'private', algorithm: 'ssh-ed25519' };

async function scenario() {
    const nodes = {};
    for (const id of ['settings-ssh', 'ssh-key-generate', 'ssh-key-progress',
        'ssh-session-create', 'ssh-session-progress', 'ssh-key-account', 'ssh-key-comment',
        'ssh-session-account', 'ssh-session-minutes', 'ssh-session-os', 'ssh-feedback']) {
        nodes[id] = {
            textContent: id, value: '', hidden: true, disabled: false, attrs: {}, events: {},
            addEventListener(event, fn) { this.events[event] = fn; },
            setAttribute(key, value) { this.attrs[key] = value; },
            removeAttribute(key) { delete this.attrs[key]; },
        };
    }
    nodes['ssh-key-account'].value = 'root';
    nodes['ssh-key-comment'].value = 'desktop';
    nodes['ssh-session-account'].value = 'admin';
    nodes['ssh-session-minutes'].value = '15';
    nodes['ssh-session-os'].value = 'windows';
    let bootstrap, generation, saving, sent, elapsed = 0, generated = 0, downloaded = 0;
    const timers = new Set();
    const controller = new AbortController();
    const context = {
        window: {
            registerPageBootstrap(name, fn) { bootstrap = fn; },
            GadnetOpenSSH: {
                generateKeyPair() { generated++; return generation.promise; },
                buildLauncher() { return { filename: 'session.cmd', content: 'launcher' }; },
            },
            GadnetStepUp: { send(method, url, payload) { sent = payload; return saving.promise; } },
        },
        document: {
            getElementById(id) { return nodes[id] || null; }, querySelector() { return null; },
            createElement() { return { click() { downloaded++; }, remove() {} }; },
            body: { appendChild() {} },
        },
        fetch: async () => ({ ok: true, json: async () => ({
            enabled: true, caller_in_admin_zone: true, keys: [], sessions: [], host: 'gadnet.lan',
        }) }),
        performance: { now: () => elapsed }, Blob,
        URL: { createObjectURL: () => 'blob:test', revokeObjectURL() {} },
        setInterval(fn) { timers.add(fn); return fn; }, clearInterval(fn) { timers.delete(fn); },
        setTimeout() {}, clearTimeout() {},
    };
    vm.runInNewContext(fs.readFileSync(path.resolve(__dirname, '../../router/api/static/js/admin-ssh.js'), 'utf8'), context);
    bootstrap({ signal: controller.signal });
    await flush();
    generation = deferred(); saving = deferred();
    const first = nodes['ssh-key-generate'].events.click();
    assert.match(nodes['ssh-key-progress'].textContent, /Creating your key/);
    assert.equal(nodes['ssh-key-generate'].attrs['aria-busy'], 'true');
    await nodes['ssh-key-generate'].events.click();
    assert.equal(generated, 1, 'repeat click must not create another key');
    nodes['ssh-key-account'].value = 'admin';
    generation.resolve(pair);
    await flush();
    assert.equal(sent.account, 'root', 'account must remain the one selected before generation');
    assert.match(nodes['ssh-key-progress'].textContent, /Key created.*background/);
    elapsed = 12000;
    for (const fn of timers) fn();
    assert.match(nodes['ssh-key-progress'].textContent, /12 s/);
    saving.resolve({ key: { persistence_pending: true, persistence_saved: false } });
    await first;
    assert.equal(downloaded, 1);
    assert.equal(timers.size, 0);
    assert.equal(nodes['ssh-key-generate'].disabled, false);
    assert.equal(nodes['ssh-key-progress'].hidden, true);
    assert.match(nodes['ssh-feedback'].textContent, /background/);

    generation = deferred(); saving = deferred();
    const unsaved = nodes['ssh-key-generate'].events.click();
    generation.resolve(pair);
    await flush();
    saving.resolve({ key: { persistence_saved: false } });
    await unsaved;
    assert.equal(downloaded, 2, 'a failed save must not discard the private key');
    assert.match(nodes['ssh-feedback'].textContent, /could not confirm saving/);

    generation = deferred(); saving = deferred();
    const failed = nodes['ssh-session-create'].events.click();
    generation.reject(new Error('generation failed'));
    await failed;
    assert.equal(nodes['ssh-session-create'].disabled, false);
    assert.equal(timers.size, 0);
    assert.match(nodes['ssh-feedback'].textContent, /generation failed/);

    generation = deferred(); saving = deferred();
    const cancelled = nodes['ssh-key-generate'].events.click();
    controller.abort();
    assert.equal(timers.size, 0);
    generation.resolve(pair);
    await cancelled;
    assert.equal(downloaded, 2, 'leaving the page must not download a pending key');
    console.log('SSH progress: generation, save wait, duplicate clicks, failure and page cleanup pass');
}
scenario().catch(error => { console.error(error); process.exitCode = 1; });
