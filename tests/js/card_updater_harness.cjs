'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const ui = path.join(__dirname, '../../tools/card-updater/internal/server/ui');

class Element {
  constructor() {
    this.listeners = {};
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.checked = false;
    this.disabled = false;
    this.textContent = '';
    this.classes = new Set();
    this.classList = {
      toggle: (k, on) => on ? this.classes.add(k) : this.classes.delete(k),
      add: (k) => this.classes.add(k), remove: (k) => this.classes.delete(k),
    };
  }
  append(...els) { this.children.push(...els); }
  appendChild(el) { this.children.push(el); }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  setAttribute() {}
  showModal() { this.open = true; }
  close() { this.open = false; }
  click() { return this.listeners.click(); }
}

async function session(cards, pkg = { version: '0.1.51' }, nativePackage = null, imageSize = 0) {
  const els = new Map();
  const el = (id) => {
    if (!els.has(id)) els.set(id, new Element());
    return els.get(id);
  };
  const calls = [];
  let job = { step: 'idle' };
  const ctx = vm.createContext({
    window: {}, navigator: { language: 'pl' }, localStorage: { getItem: () => 'pl' },
    document: { documentElement: {}, getElementById: el, createElement: () => new Element(), querySelectorAll: () => [] },
    setTimeout: () => {},
    setInterval: () => {},
    clearInterval: () => {},
    fetch: async (url, opts) => {
      const body = opts.body ? JSON.parse(opts.body) : undefined;
      calls.push({ url, body });
      const data = url === 'api/status' ? { version: 'test', package: pkg, job, can_pick_package: nativePackage !== null } :
        url === 'api/package/pick' ? nativePackage :
        url === 'api/cards' ? { cards, image_size: imageSize } : { status: 'started' };
      return { ok: true, json: async () => data };
    },
  });
  vm.runInContext(fs.readFileSync(path.join(ui, 'i18n.js'), 'utf8'), ctx);
  vm.runInContext(fs.readFileSync(path.join(ui, 'app.js'), 'utf8'), ctx);
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  await tick();
  return { el, calls, tick, setJob: (s) => { job = s; } };
}

(async () => {
  const blank = { id: 'usb', name: 'USB', size: 16e9, problem: 'not_gadnet' };
  const clean = await session([blank]);
  assert.equal(clean.el('start').disabled, false);
  assert.equal(clean.el('start').textContent, 'Wyczyść kartę i wgraj świeży system');
  clean.el('other').checked = true;
  clean.el('start').click();
  assert.equal(clean.calls.some((c) => c.url === 'api/start'), false);
  assert.match(clean.el('confirm-settings').textContent, /Wszystkie dane i ustawienia z tej karty zostaną usunięte/);
  clean.setJob({ step: 'done', clean: true, to_version: '0.1.51' });
  await clean.el('confirm-yes').click();
  await clean.tick();
  assert.deepEqual(clean.calls.find((c) => c.url === 'api/start').body,
    { source: '', target: 'usb', mode: 'install', confirm_erase: true });
  assert.match(clean.el('done-step3').textContent, /początkową konfigurację/);
  assert.equal(clean.el('done-backup').classes.has('hidden'), true);

  const minimum = 12 * 1024 ** 3;
  const small = await session([{ ...blank, size: 8e9 }], { version: '0.1.76' }, null, minimum);
  assert.equal(small.el('start').disabled, true);
  assert.match(small.el('package-note').textContent, /12\.9 GB/);
  const exact = await session([{ ...blank, size: minimum }], { version: '0.1.76' }, null, minimum);
  assert.equal(exact.el('start').disabled, false);

  const noImage = await session([blank], null);
  assert.equal(noImage.el('start').disabled, true);
  const pickedPath = 'C:\\Inne pliki\\system.gadnet-package';
  const native = await session([blank], null, { package: { file: pickedPath, version: '0.1.76' } });
  assert.equal(native.el('package-pick-btn').classes.has('hidden'), false);
  await native.el('package-pick-btn').click();
  await native.tick();
  assert.equal(native.el('package-loaded-path').textContent, pickedPath);
  assert.equal(native.el('start').disabled, false);
  const damaged = await session([{ ...blank, gadnet: true, problem: 'damaged' }]);
  assert.equal(damaged.el('start').disabled, true);
  const router = await session([{ id: 'old', settings: { hostname: 'router', version: '0.1.50' } }]);
  assert.equal(router.el('start').textContent, 'Zaktualizuj kartę');
  router.el('start').click();
  assert.match(router.el('confirm-settings').textContent, /Ustawienia routera/);
  await router.el('confirm-yes').click();
  assert.deepEqual(router.calls.find((c) => c.url === 'api/start').body,
    { source: 'old', target: 'old', mode: 'update', confirm_erase: true });
  const fingerprint = 'a'.repeat(64);
  const wipe = await session([
    { id: 'old', name: 'Router card', size: 32e9, settings: { hostname: 'router' }, wipe_fingerprint: fingerprint },
    { ...blank, id: 'other' },
  ]);
  assert.equal(wipe.el('wipe').disabled, false);
  wipe.el('other').checked = true;
  wipe.el('full-backup').checked = true;
  wipe.el('wipe').click();
  assert.match(wipe.el('confirm-text').textContent, /Router card/);
  assert.match(wipe.el('confirm-settings').textContent, /Wszystkie dane i ustawienia.*usunięte/);
  assert.equal(wipe.calls.some((c) => c.url === 'api/start'), false);
  wipe.el('confirm-no').click();
  await wipe.el('confirm-yes').click();
  assert.equal(wipe.calls.some((c) => c.url === 'api/start'), false);
  wipe.el('wipe').click();
  await wipe.el('confirm-yes').click();
  assert.deepEqual(wipe.calls.find((c) => c.url === 'api/start').body, {
    source: '', target: 'old', mode: 'reinstall', confirm_erase: true, target_fingerprint: fingerprint,
  });
  const full = await session([{ id: 'old', size: 32e9, settings: { hostname: 'router', version: '0.1.50' } }]);
  assert.equal(full.el('full-backup-wrap').classes.has('hidden'), false);
  assert.match(full.el('full-backup-help').textContent, /32.0 GB/);
  full.el('full-backup').checked = true;
  full.el('start').click();
  assert.match(full.el('confirm-settings').textContent, /cała stara karta/);
  full.setJob({ step: 'failed', backup_path: 'C:\\backup\\card.img', error: 'write failed' });
  await full.el('confirm-yes').click();
  await full.tick();
  assert.equal(full.calls.find((c) => c.url === 'api/start').body.full_backup, true);
  assert.equal(full.el('failed-full-backup').classes.has('hidden'), false);
  assert.match(full.el('failed-full-backup').textContent, /C:\\backup\\card.img/);
  assert.equal(clean.el('full-backup-wrap').classes.has('hidden'), true);
  const saved = await session([{ id: 'folder:saved', folder: 'saved', settings: { hostname: 'router' } }, blank]);
  const folderRow = saved.el('cards').children.at(-1);
  folderRow.children[0].listeners.change();
  assert.equal(saved.el('full-backup-wrap').classes.has('hidden'), true);
  console.log('Card updater: clean installation, confirmation, missing image, damaged card and update passed.');
})().catch((err) => { console.error(err); process.exitCode = 1; });
