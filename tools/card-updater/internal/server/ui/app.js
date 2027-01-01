'use strict';
(function () {
  const TEXT = window.GADNET_TEXT;
  const STEPS = ['backup', 'backup_verify', 'copy', 'check', 'download', 'write', 'verify', 'settings'];
  let lang = 'en';
  try { lang = localStorage.getItem('gadnet-lang') || ''; } catch (e) { lang = ''; }
  if (!TEXT[lang]) lang = (navigator.language || '').toLowerCase().startsWith('pl') ? 'pl' : 'en';

  let cards = [];
  let source = null;
  let target = null;
  let lastStatus = null;
  let offlinePackage = null;
  let imageSize = 0;
  let canPickPackage = false;
  let packageUIReady = false;
  let selectingPackage = false;
  let pendingStart = null;
  let toolVersion = '';
  let speed = { at: 0, done: 0, bps: 0, step: '' };

  const $ = (id) => document.getElementById(id);
  const canReinstall = (card) => !!(offlinePackage && card?.wipe_fingerprint && !card.folder);
  const canSelect = (card) => !!card.settings || canReinstall(card) || (offlinePackage && card.problem === 'not_gadnet');
  const cleanInstall = () => cards.some((c) => c.id === source && !c.folder && c.problem === 'not_gadnet');

  function t(key, params) {
    let s = (TEXT[lang] && TEXT[lang][key]) || TEXT.en[key] || key;
    Object.keys(params || {}).forEach((k) => { s = s.split('{' + k + '}').join(String(params[k])); });
    return s;
  }

  const fits = (card) => !!card && (!imageSize || card.size >= imageSize);

  function capacityNote(card, extra) {
    const text = document.createElement('div');
    text.className = 'card__problem';
    text.textContent = fits(card) ? extra : t('cards.tooSmall', { actual: size(card.size), needed: size(imageSize) });
    return text;
  }

  function size(n) {
    if (!n) return '';
    if (n >= 1e9) return t('size.gb', { n: (n / 1e9).toFixed(1) });
    return t('size.mb', { n: Math.round(n / 1e6) });
  }

  async function loadCandidates() {
    const list = $('package-candidates');
    if (!list) return;
    try {
      const data = await api('packages');
      list.textContent = '';
      if (!data.packages || !data.packages.length) {
        const empty = document.createElement('div');
        empty.className = 'empty';
        empty.textContent = t('package.none');
        list.appendChild(empty);
        return;
      }
      data.packages.forEach((pkg) => {
        const item = document.createElement('button');
        item.type = 'button';
        item.className = 'card package-candidate';
        const body = document.createElement('div');
        const title = document.createElement('div');
        title.className = 'card__name';
        title.textContent = pkg.name + ' · GADNET ' + pkg.version;
        const meta = document.createElement('div');
        meta.className = 'card__meta';
        meta.textContent = [size(pkg.size), pkg.path].join(' · ');
        body.append(title, meta);
        item.appendChild(body);
        item.addEventListener('click', () => selectPackage('package', { path: pkg.path }));
        list.appendChild(item);
      });
    } catch (_) {}
  }

  async function selectPackage(endpoint, body) {
    if (selectingPackage) return;
    const status = $('package-status');
    const controls = [$('package-pick-btn'), $('package-load-btn')];
    selectingPackage = true;
    controls.forEach((control) => { control.disabled = true; });
    status.textContent = t(endpoint === 'package/pick' ? 'package.choosing' : 'package.loading');
    try {
      const res = await api(endpoint, body);
      if (res.status === 'cancelled') {
        status.textContent = '';
        return;
      }
      offlinePackage = res.package;
      imageSize = 0;
      $('package-path-input').value = '';
      status.textContent = t('package.loaded', { version: offlinePackage.version });
      renderPackage();
      scan();
    } catch (err) {
      status.textContent = t('package.error', { error: err.message });
    } finally {
      controls.forEach((control) => { control.disabled = false; });
      selectingPackage = false;
    }
  }

  function renderPackage() {
    const note = $('package-note');
    note.textContent = offlinePackage
      ? t('cards.package', { version: offlinePackage.version }) +
        (imageSize ? ' · ' + t('cards.requiredSize', { size: size(imageSize) }) : '')
      : t('cards.noPackage');
    note.classList.toggle('note--warn', !offlinePackage);
    const path = $('package-loaded-path');
    path.textContent = offlinePackage?.file || '';
    path.classList.toggle('hidden', !path.textContent);
    $('package-pick-btn').classList.toggle('hidden', !canPickPackage);
  }

  function applyText() {
    document.documentElement.lang = lang;
    $('version').textContent = toolVersion ? t('app.version', { version: toolVersion }) : '';
    document.querySelectorAll('[data-t]').forEach((el) => { el.textContent = t(el.dataset.t); });
    renderPackage();
    if (packageUIReady) loadCandidates();
    document.querySelectorAll('.lang button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.lang === lang)));
    renderCards();
    if (lastStatus) render(lastStatus);
  }

  async function api(name, body) {
    const opts = body === undefined
      ? { method: 'GET' }
      : { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-GADNET': '1' }, body: JSON.stringify(body) };
    const r = await fetch('api/' + name, opts);
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
    return data;
  }

  function show(id) {
    document.querySelectorAll('.screen').forEach((s) => s.classList.toggle('hidden', s.id !== id));
  }

  function cardRow(c, name, checked, enabled, onPick, extra) {
    const label = document.createElement('label');
    label.className = 'card' + (enabled ? '' : ' card--off');
    const input = document.createElement('input');
    input.type = 'radio';
    input.name = name;
    input.checked = checked;
    input.disabled = !enabled;
    input.addEventListener('change', onPick);
    const body = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'card__name';
    title.textContent = (c.name || c.id) + (c.mounts && c.mounts.length ? '  (' + c.mounts.join(', ') + ')' : '');
    const meta = document.createElement('div');
    meta.className = 'card__meta';
    meta.textContent = [size(c.size), (c.bus || '').toUpperCase()].filter(Boolean).join(' · ');
    body.append(title, meta);
    if (extra) body.appendChild(extra);
    label.append(input, body);
    return label;
  }

  function renderCards() {
    const host = $('cards');
    const thost = $('targets');
    if (!host) return;
    host.textContent = '';
    thost.textContent = '';
    if (!cards.length) {
      const e = document.createElement('div');
      e.className = 'empty';
      e.textContent = t('cards.none');
      host.appendChild(e);
    }
    const real = cards.filter((c) => !c.folder);
    const folders = cards.filter((c) => c.folder);
    const isFolder = folders.some((c) => c.id === source);
    real.forEach((c) => {
      const clean = c.problem === 'not_gadnet';
      const usable = canSelect(c);
      const line = document.createElement('div');
      if (c.settings) {
        line.className = 'card__router';
        const d = c.settings.overlay_time ? new Date(c.settings.overlay_time) : null;
        line.textContent = t(c.settings.pending ? 'cards.pending' : 'cards.router', {
          host: c.settings.hostname || '?',
          version: c.settings.version || '?',
          date: d && d.getFullYear() > 2000 ? d.toLocaleDateString(lang) : '?',
        });
      } else {
        line.className = 'card__problem';
        line.textContent = clean ? t(offlinePackage ? 'cards.clean' : 'cards.cleanNeedsPackage') : t('cards.problem.' + (c.problem || 'not_gadnet'));
      }
      if (!fits(c)) line.appendChild(capacityNote(c, ''));
      host.appendChild(cardRow(c, 'source', source === c.id, usable && (fits(c) || !!c.settings), () => { source = c.id; renderCards(); }, line));
    });
    if (folders.length) {
      const h = document.createElement('h3');
      h.className = 'cards__group';
      h.textContent = t('cards.folders');
      host.appendChild(h);
      folders.forEach((c) => {
        const line = document.createElement('div');
        line.className = 'card__router';
        const d = c.settings.overlay_time ? new Date(c.settings.overlay_time) : null;
        line.textContent = t('cards.folder', {
          host: c.settings.hostname || '?',
          version: c.settings.version || '?',
          date: d && d.getFullYear() > 2000 ? d.toLocaleString(lang) : '?',
        });
        host.appendChild(cardRow(c, 'source', source === c.id, true, () => { source = c.id; renderCards(); }, line));
      });
    }
    const others = real.filter((c) => c.id !== source);
    const clean = cleanInstall();
    const selected = cards.find((c) => c.id === source);
    const canUpdate = !!selected?.settings;
    const online = $('online-download');
    const canDownload = !!selected?.settings?.has_identity && !selected.folder;
    online.disabled = !canDownload;
    const note = $('online-note');
    const downloaded = lastStatus?.download_only && lastStatus.step === 'done';
    note.classList.toggle('hidden', !!offlinePackage && !downloaded && !canDownload);
    note.textContent = downloaded ? t('online.done', { version: lastStatus.to_version })
      : t(canDownload ? 'online.available' : 'online.unavailable');
    const wipe = $('wipe');
    wipe.classList.toggle('hidden', !canReinstall(selected));
    wipe.disabled = !canReinstall(selected) || !fits(selected);
    $('full-backup-wrap').classList.toggle('hidden', !canUpdate || isFolder);
    $('full-backup-help').textContent = t('backup.help', { size: size((cards.find((c) => c.id === source) || {}).size) });
    $('other-wrap').classList.toggle('hidden', !canUpdate || isFolder || !others.length);
    const useOther = canUpdate && (isFolder || $('other').checked) && others.length > 0;
    $('targets-wrap').classList.toggle('hidden', !useOther);
    if (useOther) {
      others.forEach((c) => {
        const note = capacityNote(c, t('cards.targetNote'));
        thost.appendChild(cardRow(c, 'target', target === c.id, fits(c), () => { target = c.id; renderCards(); }, note));
      });
    }
    if (target && !others.some((c) => c.id === target)) target = null;
    $('start').classList.toggle('hidden', !!selected && !clean && !canUpdate);
    $('start').disabled = (!canUpdate && !(clean && offlinePackage)) || ((useOther || isFolder) && !target) || !fits(cards.find((c) => c.id === chosenTarget()));
    $('start').classList.toggle('btn--danger', clean);
    $('start').classList.toggle('btn--primary', !clean);
    $('start').textContent = t(clean ? 'cards.install' : 'cards.start');
  }

  async function scan() {
    $('refresh').disabled = true;
    $('start').disabled = true;
    $('online-download').disabled = true;
    $('wipe').disabled = true;
    const host = $('cards');
    host.textContent = '';
    const e = document.createElement('div');
    e.className = 'empty';
    e.textContent = t('cards.scanListing');
    host.appendChild(e);
    const pollScan = setInterval(async () => {
      try {
        const st = await api('status');
        if (st.scan && st.scan.active && st.scan.step) {
          const params = {
            name: st.scan.name || '',
            mounts: st.scan.mounts ? '(' + st.scan.mounts + ')' : '',
            done: size(st.scan.done),
            total: size(st.scan.total),
          };
          const key = (st.scan.step === 'reading' && st.scan.total > 0 && st.scan.done > 0)
            ? 'cards.scanProgress'
            : 'cards.scan' + st.scan.step.charAt(0).toUpperCase() + st.scan.step.slice(1);
          e.textContent = t(key, params);
        }
      } catch (_) {}
    }, 350);
    try {
      const data = await api('cards', {});
      cards = data.cards || [];
      imageSize = data.image_size || 0;
      renderPackage();
      if (!cards.some((c) => c.id === source && canSelect(c))) {
        const routers = cards.filter((c) => c.settings && !c.folder);
        source = routers.length === 1 ? routers[0].id : null;
        if (!source && !routers.length) {
          const blank = cards.filter((c) => offlinePackage && !c.folder && c.problem === 'not_gadnet' && fits(c));
          if (blank.length === 1) source = blank[0].id;
        }
      }
    } catch (err) {
      cards = [];
      source = null;
      target = null;
      host.textContent = '';
      const m = document.createElement('div');
      m.className = 'note note--warn';
      m.textContent = t('cards.error', { error: err.message });
      host.appendChild(m);
      return;
    } finally {
      clearInterval(pollScan);
      $('refresh').disabled = false;
    }
    renderCards();
  }

  function chosenTarget() {
    if (cleanInstall()) return source;
    const isFolder = cards.some((c) => c.folder && c.id === source);
    return ((isFolder || $('other').checked) && target) ? target : source;
  }

  function confirmStart(reinstall) {
    if ($(reinstall ? 'wipe' : 'start').disabled) return;
    const c = cards.find((x) => x.id === (reinstall ? source : chosenTarget()));
    if (!c || (reinstall && !canReinstall(c))) return;
    const clean = reinstall || cleanInstall();
    const backup = !clean && wantsFullBackup();
    pendingStart = {
      source: clean ? '' : source,
      target: c.id,
      mode: reinstall ? 'reinstall' : clean ? 'install' : 'update',
      confirm_erase: true,
    };
    if (reinstall) pendingStart.target_fingerprint = c.wipe_fingerprint;
    if (backup) pendingStart.full_backup = true;
    $('confirm-text').textContent = t('confirm.text', { name: c.name || c.id, size: size(c.size) });
    const note = $('confirm-settings');
    note.textContent = t(clean ? 'confirm.clean' : 'confirm.settings') + (backup ? ' ' + t('backup.confirm') : '');
    note.classList.toggle('note', clean);
    note.classList.toggle('note--warn', clean);
    $('confirm-yes').textContent = t(clean ? 'confirm.wipe' : 'cards.start');
    $('confirm').showModal();
  }

  async function start() {
    const request = pendingStart;
    pendingStart = null;
    $('confirm').close();
    if (!request) return;
    try {
      await api('start', request);
      speed = { at: 0, done: 0, bps: 0, step: '' };
      poll();
    } catch (err) {
      alertFailed({ error: err.message, error_code: 'generic' });
    }
  }

  function alertFailed(s) {
    show('screen-failed');
    $('failed-reason').textContent = t('error.' + (s.error_code || 'generic'));
    $('failed-detail').textContent = s.error || '';
    $('failed-folder').classList.toggle('hidden', !s.settings_dir);
    $('failed-folder').textContent = s.settings_dir ? t('failed.folder', { dir: s.settings_dir }) : '';
    renderFullBackup('failed-full-backup', s);
  }

  function wantsFullBackup() {
    return !cleanInstall() && cards.some((c) => c.id === source && c.settings && !c.folder) && $('full-backup').checked;
  }

  function renderFullBackup(id, s) {
    $(id).classList.toggle('hidden', !s.backup_path);
    $(id).textContent = s.backup_path ? t('backup.saved', { path: s.backup_path }) : '';
  }

  function eta(sec) {
    if (!isFinite(sec) || sec <= 0) return '…';
    return sec >= 90 ? t('eta.min', { n: Math.round(sec / 60) }) : t('eta.sec', { n: Math.round(sec) });
  }

  function render(s) {
    const previous = lastStatus;
    lastStatus = s;
    if (s.step === 'idle') return;
    if (s.step === 'done' && s.download_only) {
      show('screen-cards');
      if (!previous?.download_only || previous.step !== 'done') scan();
      return;
    }
    if (s.step === 'done') {
      show('screen-done');
      $('done-step2').textContent = t(s.clean ? 'done.clean2' : 'done.step2');
      $('done-step3').textContent = t(s.clean ? 'done.clean3' : 'done.step3');
      $('done-release').classList.toggle('hidden', !s.to_version);
      $('done-release').textContent = s.to_version ? t('done.release', { version: s.to_version }) : '';
      $('done-backup').classList.toggle('hidden', !s.settings_dir);
      $('done-folder').value = s.settings_dir || '';
      $('backup-copy-status').textContent = '';
      renderFullBackup('done-full-backup', s);
      return;
    }
    if (s.step === 'failed') { alertFailed(s); return; }
    show('screen-progress');
    renderFullBackup('progress-full-backup', s);
    $('progress-router').textContent = s.router
      ? t('progress.router', { host: s.router, from: s.from_version || '?', to: s.to_version || '…' }) : '';
    const steps = $('steps');
    steps.textContent = '';
    const steps_ = s.download_only ? ['copy', 'check', 'download'] : STEPS.filter((n) => !(!s.full_backup && (n === 'backup' || n === 'backup_verify')) && !((s.offline || offlinePackage) && n === 'download') && !(s.clean && (n === 'copy' || n === 'settings')));
    const at = steps_.indexOf(s.step);
    steps_.forEach((name, i) => {
      const li = document.createElement('li');
      li.textContent = t('step.' + name);
      if (i < at) li.className = 'is-done';
      if (i === at) li.className = 'is-active';
      steps.appendChild(li);
    });
    const pct = s.total > 0 ? Math.min(100, (100 * s.done) / s.total) : 0;
    $('bar-fill').style.width = pct.toFixed(1) + '%';
    $('bar').setAttribute('aria-valuenow', String(Math.round(pct)));
    const now = Date.now();
    if (speed.step !== s.step) speed = { at: now, done: s.done, bps: 0, step: s.step };
    else if (now - speed.at > 1500) {
      const bps = (s.done - speed.done) / ((now - speed.at) / 1000);
      speed.bps = speed.bps ? speed.bps * 0.7 + bps * 0.3 : bps;
      speed.at = now;
      speed.done = s.done;
    }
    $('bar-text').textContent = s.total > 0
      ? t('progress.bytes', { done: size(s.done), total: size(s.total), speed: size(speed.bps), eta: eta((s.total - s.done) / speed.bps) })
      : t('progress.working');
  }

  async function poll() {
    try {
      const data = await api('status');
	  $('connection-warning').classList.add('hidden');
      render(data.job);
      if (data.job.step !== 'done' && data.job.step !== 'failed') setTimeout(poll, 700);
    } catch (err) {
	  $('connection-warning').classList.remove('hidden');
      setTimeout(poll, 2000);
    }
  }

  async function quit() {
    try { await api('quit', {}); } catch (e) { }
    show('screen-closed');
  }

  async function copyBackupPath() {
    const input = $('done-folder');
    if (!input.value) return;
    try {
      await navigator.clipboard.writeText(input.value);
      $('backup-copy-status').textContent = t('done.backupCopied');
    } catch (err) {
      input.focus();
      input.select();
      $('backup-copy-status').textContent = t('done.backupCopyManual');
    }
  }

  document.querySelectorAll('.lang button').forEach((b) => b.addEventListener('click', () => {
    lang = b.dataset.lang;
    try { localStorage.setItem('gadnet-lang', lang); } catch (e) { }
    applyText();
  }));
  $('refresh').addEventListener('click', scan);
  $('other').addEventListener('change', renderCards);
  $('start').addEventListener('click', () => confirmStart(false));
  $('online-download').addEventListener('click', async () => {
    $('online-download').disabled = true;
    try {
      await api('download', { source });
      speed = { at: 0, done: 0, bps: 0, step: '' };
      poll();
    } catch (err) {
      alertFailed({ error: err.message, error_code: 'generic' });
    }
  });
  $('wipe').addEventListener('click', () => confirmStart(true));
  $('confirm').addEventListener('close', () => { pendingStart = null; });
  $('confirm-yes').addEventListener('click', start);
  $('confirm-no').addEventListener('click', () => {
    pendingStart = null;
    $('confirm').close();
  });
  $('again').addEventListener('click', () => { show('screen-cards'); scan(); });
  $('close').addEventListener('click', quit);
  $('close2').addEventListener('click', quit);
  $('copy-backup-path').addEventListener('click', copyBackupPath);
  const pathInput = $('package-path-input');
  const loadEnteredPath = () => {
    const entered = (pathInput.value || '').trim().replace(/^"(.+)"$/, '$1');
    if (entered) return selectPackage('package', { path: entered });
    pathInput.focus();
  };
  $('package-load-btn').addEventListener('click', loadEnteredPath);
  $('package-pick-btn').addEventListener('click', () => selectPackage('package/pick', {}));
  pathInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') {
      event.preventDefault();
      loadEnteredPath();
    }
  });

  applyText();
  api('status').then((data) => {
    toolVersion = data.version || '';
    $('version').textContent = toolVersion ? t('app.version', { version: toolVersion }) : '';
    offlinePackage = data.package || null;
    canPickPackage = data.can_pick_package === true;
    packageUIReady = true;
    $('package-picker').classList.remove('hidden');
    renderPackage();
    loadCandidates();
    if (data.job && data.job.step !== 'idle') { render(data.job); poll(); } else { scan(); }
  }).catch(() => scan());
})();
