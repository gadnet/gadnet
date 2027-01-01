'use strict';

(function () {
    const API = '/admin/api/ssh';
    const SESSION_CHOICES = [15, 60, 240, 480, 1440];
    const $ = (id) => document.getElementById(id);

    let state = null;
    let pageSignal;
    let keyOperation = false;
    let persistenceTimer;

    function keyProgress(buttonId, statusId) {
        if (keyOperation) return null;
        keyOperation = true;
        const btn = $(buttonId);
        const status = $(statusId);
        const label = btn ? btn.textContent : '';
        const started = performance.now();
        let phase = tr('ssh.progressGenerating', 'Creating your key in this browser…');
        const update = () => {
            if (!status) return;
            status.hidden = false;
            status.textContent = tr('ssh.progressElapsed', '{phase} Elapsed: {seconds} s.', {
                phase, seconds: Math.floor((performance.now() - started) / 1000),
            });
        };
        if (btn) {
            btn.disabled = true;
            btn.setAttribute('aria-busy', 'true');
            btn.textContent = tr('ssh.progressWorking', 'Preparing…');
        }
        update();
        const timer = setInterval(update, 1000);
        const signal = pageSignal;
        let stopped = false;
        const stop = () => {
            if (stopped) return;
            stopped = true;
            clearInterval(timer);
            keyOperation = false;
            if (btn) {
                btn.disabled = false;
                btn.removeAttribute('aria-busy');
                btn.textContent = label;
            }
            if (status) status.hidden = true;
            if (signal) signal.removeEventListener('abort', stop);
        };
        if (signal) signal.addEventListener('abort', stop, { once: true });
        return {
            saving(session = false) {
                phase = session
                    ? tr('ssh.progressSession', 'Key created. Confirm access if asked, then wait for the router to prepare your session file. The exact remaining time is unavailable.')
                    : tr('ssh.progressApplying', 'Key created. Confirm access if asked. Applying access; the full configuration will be saved in the background.');
                update();
            },
            stop,
        };
    }

    function tr(key, fallback, params) {
        let text = fallback;
        if (typeof window.t === 'function') {
            const translated = window.t(key, fallback, params);
            if (translated && translated !== key) return translated;
        }
        if (params) {
            Object.keys(params).forEach((k) => {
                text = text.split('{' + k + '}').join(String(params[k]));
            });
        }
        return text;
    }

    function toast(message, type) {
        const T = window.Toast;
        if (T && typeof T[type] === 'function') T[type](message);
        const fb = $('ssh-feedback');
        if (fb) fb.textContent = message;
    }

    function errorText(err) {
        if (err && err.code) return tr(err.code, err.message || '');
        return (err && err.message) || tr('ssh.error.generic', 'The change did not succeed.');
    }

    function send(method, path, payload) {
        if (!window.GadnetStepUp) return Promise.reject(new Error('step-up helper missing'));
        return window.GadnetStepUp.send(method, API + path, payload, {
            prompt: tr('ssh.stepUpPrompt', 'Changing SSH access needs a fresh confirmation. Confirm with your passkey to continue.'),
        }, pageSignal);
    }

    function when(ts) {
        if (!ts) return tr('ssh.never', 'never');
        return new Date(Number(ts) * 1000).toLocaleString();
    }

    function download(filename, content, mime) {
        const blob = new Blob([content], { type: mime || 'application/octet-stream' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    async function copy(text) {
        try {
            await navigator.clipboard.writeText(text);
            toast(tr('ssh.copied', 'Copied.'), 'success');
        } catch (e) {
            toast(tr('ssh.copyFailed', 'Copying is not allowed here; select the text instead.'), 'error');
        }
    }

    function cell(row, content) {
        const td = document.createElement('td');
        if (content instanceof Node) td.appendChild(content);
        else td.textContent = content == null ? '' : String(content);
        row.appendChild(td);
        return td;
    }

    function button(label, onClick, danger) {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = danger ? 'btn btn-danger btn-sm' : 'btn btn-secondary btn-sm';
        b.textContent = label;
        b.addEventListener('click', onClick);
        return b;
    }

    function emptyRow(tbody, cols, text) {
        const tr_ = document.createElement('tr');
        const td = cell(tr_, text);
        td.colSpan = cols;
        td.className = 'text-muted';
        tbody.appendChild(tr_);
    }

    function renderKeys() {
        const tbody = $('ssh-keys-body');
        if (!tbody) return;
        tbody.textContent = '';
        const keys = (state && state.keys) || [];
        if (!keys.length) {
            emptyRow(tbody, 5, tr('ssh.noKeys', 'No permanent keys yet.'));
            return;
        }
        keys.forEach((k) => {
            const row = document.createElement('tr');
            cell(row, k.account);
            const label = document.createElement('div');
            const name = document.createElement('strong');
            name.textContent = k.comment || k.algorithm;
            const fp = document.createElement('code');
            fp.textContent = k.fingerprint;
            label.append(name, document.createElement('br'), fp);
            if (k.verify_required) {
                label.append(document.createElement('br'), document.createTextNode(tr('ssh.pinRequired', 'security key PIN required')));
            }
            cell(row, label);
            cell(row, when(k.created_at) + (k.created_by ? ' · ' + k.created_by : ''));
            cell(row, when(k.last_used_at));
            cell(row, button(tr('ssh.delete', 'Delete'), () => deleteKey(k), true));
            tbody.appendChild(row);
        });
    }

    function renderSessions() {
        const tbody = $('ssh-sessions-body');
        if (!tbody) return;
        tbody.textContent = '';
        const sessions = (state && state.sessions) || [];
        if (!sessions.length) {
            emptyRow(tbody, 5, tr('ssh.noSessions', 'No temporary sessions are valid now.'));
            return;
        }
        sessions.forEach((s) => {
            const row = document.createElement('tr');
            cell(row, s.account);
            cell(row, s.issued_to);
            cell(row, s.source_address);
            cell(row, when(s.valid_before));
            cell(row, button(tr('ssh.revoke', 'Revoke'), () => revokeSession(s), true));
            tbody.appendChild(row);
        });
    }

    function renderMinutes() {
        const select = $('ssh-session-minutes');
        if (!select || !state) return;
        const max = state.session_max_minutes;
        const choices = SESSION_CHOICES.filter((m) => m <= max);
        if (!choices.includes(state.session_default_minutes)) choices.push(state.session_default_minutes);
        choices.sort((a, b) => a - b);
        const previous = select.value;
        select.textContent = '';
        choices.forEach((m) => {
            const o = document.createElement('option');
            o.value = String(m);
            o.textContent = m < 60
                ? tr('ssh.minutes', '{n} minutes', { n: m })
                : tr('ssh.hours', '{n} h', { n: Math.round((m / 60) * 10) / 10 });
            select.appendChild(o);
        });
        select.value = previous && choices.includes(Number(previous)) ? previous : String(state.session_default_minutes);
    }

    function render() {
        if (!state) return;
        const line = $('ssh-status-line');
        if (line) {
            line.textContent = state.enabled
                ? (state.running
                    ? tr('ssh.statusOn', 'SSH is on and listening on {addresses}.', { addresses: state.listen.join(', ') })
                    : tr('ssh.statusStarting', 'SSH is switched on but the service is not running yet.'))
                : tr('ssh.statusOff', 'SSH is off. Nothing listens on port 22.');
        }
        const enabled = $('ssh-enabled-toggle');
        if (enabled) enabled.checked = !!state.enabled;
        const root = $('ssh-root-toggle');
        const hasRootKey = (state.keys || []).some((k) => k.account === 'root');
        if (root) {
            root.checked = !!state.allow_root;
            root.disabled = !state.enabled || (!hasRootKey && !state.allow_root);
            root.title = hasRootKey ? '' : tr('ssh.rootNeedsKey', 'Add a key for the root account first.');
        }
        const addr = $('ssh-address');
        if (addr) addr.textContent = 'admin@' + state.host;
        const fp = $('ssh-host-fingerprint');
        if (fp) fp.textContent = state.host_key ? state.host_key.fingerprint : tr('ssh.noHostKey', 'created when SSH is first switched on');
        const persistence = $('ssh-persistence-status');
        if (persistence) persistence.textContent = state.persistence_pending
            ? tr('ssh.savePending', 'Access is ready. Saving configuration in the background. Keep the router powered until this finishes.')
            : tr('ssh.saveComplete', 'No changes waiting to be saved.');
        const sessionRoot = document.querySelector('#ssh-session-account option[value="root"]');
        if (sessionRoot) sessionRoot.disabled = !state.allow_root;
        const create = $('ssh-session-create');
        if (create) create.disabled = keyOperation || !state.enabled || !state.caller_in_admin_zone;
        const hint = $('ssh-session-zone-hint');
        if (hint) hint.hidden = !!state.caller_in_admin_zone;
        const doas = $('ssh-doas-state');
        if (doas) {
            doas.textContent = state.admin_doas
                ? tr('ssh.doasOn', 'The admin account can become root with its doas password.')
                : tr('ssh.doasOff', 'The admin account has no root rights.');
        }
        const clear = $('ssh-doas-clear');
        if (clear) clear.disabled = !state.admin_doas;
        renderKeys();
        renderSessions();
        renderMinutes();
    }

    async function load() {
        const signal = pageSignal;
        clearTimeout(persistenceTimer);
        try {
            const resp = await fetch(API, { credentials: 'same-origin', headers: { Accept: 'application/json' }, signal: pageSignal });
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            state = await resp.json();
            render();
            if (state.persistence_pending && !(signal && signal.aborted)) {
                persistenceTimer = setTimeout(() => {
                    if (pageSignal === signal && !(signal && signal.aborted)) load();
                }, 3000);
            }
        } catch (e) {
            if (e && e.name === 'AbortError') return;
            const line = $('ssh-status-line');
            if (line) line.textContent = tr('ssh.loadFailed', 'Could not read the SSH settings.');
        }
    }

    async function onToggle() {
        const enabled = $('ssh-enabled-toggle');
        const root = $('ssh-root-toggle');
        const wantEnabled = !!(enabled && enabled.checked);
        const wantRoot = !!(root && root.checked) && wantEnabled;
        if (state && state.enabled && !wantEnabled) {
            const ok = await window.GadnetStepUp.confirmDialog(
                tr('ssh.confirmOff', 'Turn SSH off? Open SSH sessions are ended.'),
                tr('ssh.turnOff', 'Turn off'),
                tr('ssh.title', 'SSH access'),
                true
            );
            if (!ok) { render(); return; }
        }
        try {
            await send('PUT', '/enabled', { enabled: wantEnabled, allow_root: wantRoot });
            toast(wantEnabled ? tr('ssh.turnedOn', 'SSH access is on.') : tr('ssh.turnedOff', 'SSH access is off.'), 'success');
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    function keyAccount() {
        const sel = $('ssh-key-account');
        return sel ? sel.value : 'admin';
    }

    function keyComment() {
        const input = $('ssh-key-comment');
        return input ? input.value.trim() : '';
    }

    async function addPublicKey(line, source, verify, account = keyAccount(), comment = keyComment()) {
        const answer = await send('POST', '/keys', {
            account,
            public_key: line,
            comment,
            source,
            verify_required: !!verify,
        });
        return answer.key;
    }

    async function onGenerate() {
        const signal = pageSignal;
        const progress = keyProgress('ssh-key-generate', 'ssh-key-progress');
        if (!progress) return;
        try {
            const account = keyAccount();
            const comment = keyComment();
            const label = comment || ('gadnet-' + account);
            const pair = await window.GadnetOpenSSH.generateKeyPair(label);
            if (signal && signal.aborted) return;
            progress.saving();
            const added = await addPublicKey(pair.publicLine, 'generated', false, account, comment);
            const short = pair.algorithm === 'ssh-ed25519' ? 'ed25519' : 'ecdsa';
            const file = 'gadnet_' + account + '_' + short;
            download(file, pair.privateKey, 'application/octet-stream');
            const box = $('ssh-generated');
            if (box) {
                $('ssh-generated-passphrase').textContent = 'ssh-keygen -p -f ' + file;
                $('ssh-generated-command').textContent = 'ssh -i ' + file + ' ' + account + '@' + state.host;
                box.hidden = false;
            }
            if (added.persistence_pending) {
                toast(tr('ssh.keyReadySaving', 'Key added and private key downloaded. Access is ready; configuration is being saved in the background.'), 'success');
            } else if (added.persistence_saved === false) {
                toast(tr('ssh.keySaveFailed', 'Key added and private key downloaded, but the router could not confirm saving it for the next restart. Keep the downloaded file and check the system logs.'), 'error');
            } else {
                toast(tr('ssh.keyGenerated', 'Key added. The private key was downloaded.'), 'success');
            }
        } catch (err) {
            toast(errorText(err), 'error');
        } finally {
            progress.stop();
        }
        await load();
    }

    async function onAddPasted() {
        const area = $('ssh-key-paste');
        const verify = $('ssh-key-verify');
        const text = area ? area.value.trim() : '';
        if (!text) {
            toast(tr('ssh.error.empty', 'Paste a public key.'), 'error');
            return;
        }
        try {
            const added = await addPublicKey(text, 'uploaded', verify && verify.checked);
            if (area) area.value = '';
            if (added.persistence_pending) {
                toast(tr('ssh.publicKeyReadySaving', 'Public key applied. Configuration is being saved in the background.'), 'success');
            } else if (added.persistence_saved === false) {
                toast(tr('ssh.publicKeySaveFailed', 'Public key applied, but the router could not confirm saving it for the next restart. Check the system logs.'), 'error');
            } else {
                toast(tr('ssh.keyAdded', 'Public key added.'), 'success');
            }
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    function onFilePicked(event) {
        const file = event.target.files && event.target.files[0];
        if (!file) return;
        if (file.size > 8192) {
            toast(tr('ssh.error.too_long', 'The key is too long.'), 'error');
            return;
        }
        file.text().then((text) => {
            const area = $('ssh-key-paste');
            if (area) area.value = text.trim();
        });
        event.target.value = '';
    }

    async function deleteKey(k) {
        const ok = await window.GadnetStepUp.confirmDialog(
            tr('ssh.confirmDelete', 'Delete the key {name}? It stops working at once and open sessions made with it end.', { name: k.comment || k.fingerprint }),
            tr('ssh.delete', 'Delete'),
            tr('ssh.title', 'SSH access'),
            true
        );
        if (!ok) return;
        try {
            await send('DELETE', '/keys/' + encodeURIComponent(k.id));
            toast(tr('ssh.keyDeleted', 'Key deleted.'), 'success');
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    async function onCreateSession() {
        const signal = pageSignal;
        const progress = keyProgress('ssh-session-create', 'ssh-session-progress');
        if (!progress) return;
        try {
            const account = $('ssh-session-account').value;
            const minutes = parseInt($('ssh-session-minutes').value, 10);
            const os = $('ssh-session-os').value;
            const pair = await window.GadnetOpenSSH.generateKeyPair('gadnet-session');
            if (signal && signal.aborted) return;
            progress.saving(true);
            const issued = await send('POST', '/sessions', { account, minutes, public_key: pair.publicLine });
            const file = window.GadnetOpenSSH.buildLauncher({
                os,
                privateKey: pair.privateKey,
                certificate: issued.certificate,
                knownHosts: issued.known_hosts,
                user: issued.username,
                host: issued.host,
                alias: issued.host_key_alias,
                port: issued.port,
                validBefore: issued.valid_before,
                sourceAddress: issued.source_address,
            });
            download(file.filename, file.content, file.mime);
            toast(tr('ssh.sessionReady', 'Session file downloaded. Run it to connect; it works until {until}.', { until: when(issued.valid_before) }), 'success');
        } catch (err) {
            toast(errorText(err), 'error');
        } finally {
            progress.stop();
        }
        await load();
    }

    async function revokeSession(s) {
        const ok = await window.GadnetStepUp.confirmDialog(
            tr('ssh.confirmRevoke', 'Revoke this session? Its file stops working and an open connection made with it ends.'),
            tr('ssh.revoke', 'Revoke'),
            tr('ssh.title', 'SSH access'),
            true
        );
        if (!ok) return;
        try {
            await send('DELETE', '/sessions/' + encodeURIComponent(s.serial));
            toast(tr('ssh.sessionRevoked', 'Session revoked.'), 'success');
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    async function onDoasSet() {
        try {
            const answer = await send('POST', '/admin-password');
            const box = $('ssh-doas-reveal');
            $('ssh-doas-password').textContent = answer.password;
            if (box) box.hidden = false;
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    async function onDoasClear() {
        const ok = await window.GadnetStepUp.confirmDialog(
            tr('ssh.confirmDoasClear', 'Take root rights away from the admin account? doas stops working for it.'),
            tr('ssh.doasClear', 'Take root rights away'),
            tr('ssh.title', 'SSH access'),
            true
        );
        if (!ok) return;
        try {
            await send('DELETE', '/admin-password');
            const box = $('ssh-doas-reveal');
            if (box) box.hidden = true;
            toast(tr('ssh.doasCleared', 'The admin account has no root rights now.'), 'success');
        } catch (err) {
            toast(errorText(err), 'error');
        }
        await load();
    }

    function init(ctx) {
        clearTimeout(persistenceTimer);
        pageSignal = ctx && ctx.signal;
        if (pageSignal) pageSignal.addEventListener('abort', () => clearTimeout(persistenceTimer), { once: true });
        const section = $('settings-ssh');
        if (!section) return;
        state = null;
        const on = (id, ev, fn) => { const node = $(id); if (node) node.addEventListener(ev, fn); };
        on('ssh-enabled-toggle', 'change', onToggle);
        on('ssh-root-toggle', 'change', onToggle);
        on('ssh-key-generate', 'click', onGenerate);
        on('ssh-key-add', 'click', onAddPasted);
        on('ssh-key-file-pick', 'click', () => $('ssh-key-file').click());
        on('ssh-key-file', 'change', onFilePicked);
        on('ssh-session-create', 'click', onCreateSession);
        on('ssh-doas-set', 'click', onDoasSet);
        on('ssh-doas-clear', 'click', onDoasClear);
        on('ssh-copy-known-hosts', 'click', () => {
            if (state && state.host_key) copy(state.host_key.known_hosts);
        });
        on('ssh-doas-copy', 'click', () => copy($('ssh-doas-password').textContent));
        load();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('settings', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
