import {
    apiFetch,
    apiPostMultipart,
    esc,
    formatDate,
    formStateController,
    setupDialogA11y,
    splitCsv,
    t,
    toast,
    validateLocalDomain,
    validateFqdn,
    IPV4_RE,
} from './shared.js';

const formStates = new WeakMap();
function ensureFormState(form, options) {
    if (!form) return null;
    let s = formStates.get(form);
    if (!s) {
        s = formStateController(form, options || {});
        formStates.set(form, s);
    }
    return s;
}

const LOCAL_BASE = '/admin/api/certificates/local';
const CUSTOM_BASE = '/admin/api/certificates/custom';

let busRef = null;
function _panelToWire(id) {
    const root = document.getElementById(id);
    if (!root || root.dataset.certWired === '1') return null;
    return root;
}

function wireSubTabs(navSelector, btnIds, panelIds) {
    const buttons = btnIds.map(id => document.getElementById(id));
    const panels = panelIds.map(id => document.getElementById(id));
    if (buttons.some(b => !b) || panels.some(p => !p)) return;

    function show(idx) {
        buttons.forEach((b, i) => {
            const isActive = i === idx;
            b.classList.toggle('active', isActive);
            b.classList.toggle('is-active', isActive);
            b.setAttribute('aria-selected', isActive ? 'true' : 'false');
            b.setAttribute('tabindex', isActive ? '0' : '-1');
        });
        panels.forEach((p, i) => {
            p.hidden = i !== idx;
        });
        const fragment = window.location.hash.slice(1);
        if (panelIds.includes(fragment) && fragment !== panelIds[idx]) {
            const url = new URL(window.location.href);
            url.hash = panelIds[idx];
            window.history.replaceState({ ...window.history.state, url: url.href }, '', url.href);
        }
    }

    buttons.forEach((b, i) => {
        b.addEventListener('click', () => show(i));
        b.addEventListener('keydown', (e) => {
            let target = null;
            if (e.key === 'ArrowRight') target = (i + 1) % buttons.length;
            else if (e.key === 'ArrowLeft') target = (i - 1 + buttons.length) % buttons.length;
            else if (e.key === 'Home') target = 0;
            else if (e.key === 'End') target = buttons.length - 1;
            if (target != null) {
                e.preventDefault();
                show(target);
                buttons[target].focus();
            }
        });
    });
}

function statusBadgeLocal(status) {
    const map = {
        active: 'status-badge--ok',
        needs_renew: 'status-badge--warn',
        expired: 'status-badge--danger',
        revoked: 'status-badge--muted',
    };
    const labels = {
        active: t('admin.certs.domains.status.active', 'active'),
        needs_renew: t('admin.certs.domains.status.needsRenew', 'needs_renew'),
        expired: t('admin.certs.domains.status.expired', 'expired'),
        revoked: t('admin.certs.domains.status.revoked', 'revoked'),
    };
    return `<span class="status-badge ${map[status] || ''}">${esc(labels[status] || status)}</span>`;
}

function expiryBadge(expiry) {
    if (!expiry) return '-';
    const days = Math.round((new Date(expiry) - Date.now()) / 86_400_000);
    const cls = days < 0 ? 'status-badge--danger' : (days < 14 ? 'status-badge--warn' : 'status-badge--ok');
    const label = days < 0
        ? t('admin.certs.domains.expiredDaysAgo', 'expired {days}d ago', { days: -days })
        : t('admin.certs.domains.daysShort', '{days}d', { days });
    return `<span class="status-badge ${cls}" title="${esc(new Date(expiry).toISOString())}">${esc(label)}</span>`;
}

const CACHE_OPTS = { storage: 'session' };
const CACHE_KEY = 'certs:domains';

function mockOn() {
    return !!(window.MockDataService && window.MockDataService.useMockData);
}

function invalidateDomainsCache() {
    if (window.InstantCache && window.InstantCache.invalidate) {
        window.InstantCache.invalidate(CACHE_KEY, CACHE_OPTS);
        window.InstantCache.invalidate('certs:list', CACHE_OPTS);
        window.InstantCache.invalidate('certs:status', CACHE_OPTS);
    }
}

function applyLocalList(data, meta) {
    const container = document.getElementById('local-domain-list-container');
    if (!container) return;
    if (window.PageFreshness) window.PageFreshness.markFrom(meta);
    const records = (data && data.records) || [];
    if (records.length === 0) {
        container.innerHTML = `<p class="empty-state">${esc(t('admin.certs.domains.none', 'No local domain certificates yet.'))}</p>`;
        return;
    }
    const rows = records.map(r => `
            <tr data-bot-algo="${esc(r.sync_algorithm || '')}" data-record-id="${esc(r.record_id)}" data-serial="${esc(r.cert_serial || '')}" data-domain="${esc(r.domain)}" data-ip="${esc(r.ip || '')}">
                <td>${esc(r.domain)}</td>
                <td>${esc(r.ip || '—')}</td>
                <td><code class="local-cert-serial">${esc(r.cert_serial || '-')}</code></td>
                <td>${expiryBadge(r.cert_expiry)}</td>
                <td>${statusBadgeLocal(r.status)}</td>
                <td>${r.auto_renew ? `<span class="status-badge status-badge--ok">${esc(t('admin.certs.domains.autoRenewOn', 'on'))}</span>` : `<span class="status-badge status-badge--muted">${esc(t('admin.certs.domains.autoRenewOff', 'off'))}</span>`}</td>
                <td><button type="button" class="btn btn-secondary js-cert-actions" aria-haspopup="dialog"
                    aria-controls="local-actions-dialog" aria-label="${esc(t('devices.action.menu_label', 'Actions for {name}', { name: r.domain }))}"><span aria-hidden="true">☰</span></button></td>
            </tr>`).join('');
    container.innerHTML = `
        <table class="data-table">
            <thead><tr>
                <th>${esc(t('admin.certs.domains.col.domain', 'Domain'))}</th><th>IP</th><th>${esc(t('admin.certs.col.serial', 'Serial'))}</th><th>${esc(t('admin.certs.domains.col.expiresIn', 'Expires in'))}</th>
                <th>${esc(t('admin.certs.col.status', 'Status'))}</th><th>${esc(t('admin.certs.domains.col.autoRenew', 'Auto-renew'))}</th><th>${esc(t('admin.certs.col.actions', 'Actions'))}</th>
            </tr></thead>
            <tbody>${rows}</tbody>
        </table>`;
}

async function loadLocalList(signal) {
    const container = document.getElementById('local-domain-list-container');
    if (!container) return;
    let painted = false;
    if (!mockOn() && window.InstantCache) {
        painted = window.InstantCache.hydrate(CACHE_KEY, applyLocalList, CACHE_OPTS);
        if (painted && window.InstantCache.read(
            CACHE_KEY,
            Object.assign({}, CACHE_OPTS, { maxAgeSeconds: window.InstantCache.swrFloorSeconds() })
        )) {
            return;
        }
    }
    try {
        const data = await apiFetch('/list', { base: LOCAL_BASE, signal });
        applyLocalList(data);
        if (!mockOn() && window.InstantCache) {
            window.InstantCache.store(CACHE_KEY, data, CACHE_OPTS);
        }
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (!painted) {
            container.innerHTML = `<p class="error-message">${esc(t('admin.certs.loadFailed', 'Failed to load: {error}', { error: e.message }))}</p>`;
        }
    }
}

const botSystems = {
    linux: ['Linux (systemd)', ['nginx', 'apache2', 'httpd', 'files']],
    alpine: ['Alpine Linux (OpenRC)', ['nginx', 'apache2', 'files']],
    mac: ['macOS', ['nginx', 'apachectl', 'files']],
    bsd: ['FreeBSD', ['nginx', 'apache24', 'files']],
    windows: ['Windows (PowerShell)', ['files', 'iis']],
};

function botCommand(domain, algorithm, system, service) {
    if (!/^[a-z0-9][a-z0-9.-]*$/.test(domain) || !botSystems[system]?.[1].includes(service)) return '';
    const origin = window.location.origin;
    if (!/^https:\/\/[a-z0-9.:[\]-]+$/i.test(origin)) return '';
    const windows = system === 'windows';
    const prefix = domain + '-' + window.location.host.replace(/[^a-z0-9.-]/gi, '_') + '-';
    const files = [
        [prefix + 'gadnet_certbot.py', '/static/tools/gadnet_certbot.py'],
        [prefix + 'router-ca.pem', '/pki/ca.pem'],
    ];
    if (algorithm === 'pq') files.push([prefix + 'issuer-pq.pem', '/ca-pq.pem']);
    const downloads = files.map(([name, path]) => windows
        ? `Invoke-WebRequest -UseBasicParsing -Uri '${origin}${path}' -OutFile '${name}' -ErrorAction Stop`
        : `curl --fail --silent --show-error '${origin}${path}' --output '${name}'`);
    let hook = '';
    if (service === 'iis') hook = ' --iis';
    else if (service !== 'files') {
        const reload = { linux: `systemctl reload ${service}`, alpine: `rc-service ${service} reload`,
            mac: service === 'nginx' ? 'nginx -s reload' : 'apachectl graceful', bsd: `service ${service} reload` };
        hook = ` --reload ${reload[system]}`;
    }
    const interpreter = windows ? 'py -3' : 'python3';
    downloads.push(`${interpreter} '${prefix}gadnet_certbot.py' --install-schedule --router '${origin}' --domain '${domain}' --router-ca '${prefix}router-ca.pem' --issuer-ca '${prefix}${algorithm === 'pq' ? 'issuer-pq.pem' : 'router-ca.pem'}' --key privkey.pem --fullchain fullchain.pem${hook}`);
    return downloads.join(windows ? '\n' : ' &&\n');
}

function mountBotSetup(container, settings) {
    if (!container) return;
    const label = (key, fallback) => esc(t('admin.certs.bot.' + key, fallback));
    container.innerHTML = `<fieldset class="form-field cert-bot-setup">
        <legend>${label('title', 'Automatic certificate installation')}</legend>
        <label class="form-field"><span>${label('system', 'Server operating system')}</span><select data-bot-os></select></label>
        <label class="form-field"><span>${label('service', 'HTTPS service')}</span><select data-bot-service></select></label>
        <p data-bot-hint class="form-hint"></p>
        <label class="form-field"><span>${label('command', 'Installation command')}</span><textarea rows="6" readonly data-bot-command></textarea></label>
        <button type="button" class="btn btn-secondary" data-bot-copy>${label('copy', 'Copy command')}</button>
    </fieldset>`;
    const os = container.querySelector('[data-bot-os]');
    const service = container.querySelector('[data-bot-service]');
    const output = container.querySelector('[data-bot-command]');
    const copy = container.querySelector('[data-bot-copy]');
    for (const [value, [name]] of Object.entries(botSystems)) os.add(new Option(name, value));
    function render() {
        const { domain, algorithm, enabled } = settings();
        let hint;
        if (!enabled || algorithm === 'dual') hint = t('admin.certs.bot.unsupported', 'Enable auto-renew and choose a classical or PQ certificate to use the client.');
        else if (algorithm === 'pq' && service.value === 'iis') hint = t('admin.certs.bot.iisClassical', 'Choose a classical certificate for IIS.');
        else if (!domain) hint = t('admin.certs.bot.enterDomain', 'Enter the server domain to generate the command.');
        output.value = hint ? '' : botCommand(domain, algorithm, os.value, service.value);
        container.querySelector('[data-bot-hint]').textContent = hint || t('admin.certs.bot.instructions', 'Run once in a permanent, protected folder containing the saved privkey.pem. Install Python 3.8+ and OpenSSL 3 (3.5+ for PQ), trust the router CA, and run as the service administrator. The daily job writes fullchain.pem here. Point the service at these PEM files or select an existing IIS SNI binding for this hostname.');
        output.parentElement.hidden = copy.hidden = !output.value;
    }
    os.onchange = () => {
        service.replaceChildren();
        for (const name of botSystems[os.value][1]) {
            const title = name === 'files' ? t('admin.certs.bot.files', 'PEM files (service handles reload)') : name === 'iis' ? 'Microsoft IIS' : name;
            service.add(new Option(title, name));
        }
        render();
    };
    service.onchange = render;
    copy.onclick = async () => {
        try { await navigator.clipboard.writeText(output.value); }
        catch (_) { output.focus(); output.select(); }
    };
    os.onchange();
    return render;
}


function setLocalSheetStep(dialog, step) {
    for (const section of dialog.querySelectorAll('[data-cert-step]')) {
        section.hidden = !section.dataset.certStep.split(' ').includes(step);
    }
    dialog.dataset.configSheet = step === 'key' ? 'wide' : '';
    dialog.setAttribute('aria-labelledby', step === 'key' ? 'local-key-title' : 'local-actions-title');
}

function showKeyDialog(payload, installCommand = '') {
    const dlg = document.getElementById('local-actions-dialog');
    const cert = document.getElementById('local-key-cert');
    const key = document.getElementById('local-key-private');
    const ack = document.getElementById('local-key-saved-ack');
    const closeBtn = document.getElementById('local-key-close');
    const copyCertBtn = document.getElementById('local-key-copy-cert');
    const copyKeyBtn = document.getElementById('local-key-copy-key');
    const pqBlock = document.getElementById('local-key-pq-block');
    const pqCert = document.getElementById('local-key-pq-cert');
    const pqKey = document.getElementById('local-key-pq-private');
    const copyPqCertBtn = document.getElementById('local-key-copy-pq-cert');
    const copyPqKeyBtn = document.getElementById('local-key-copy-pq-key');
    if (!dlg || !cert || !key || !ack || !closeBtn) return;
    setLocalSheetStep(dlg, 'key');
    const botResult = document.getElementById('local-key-bot-result');
    if (botResult) {
        botResult.hidden = !installCommand;
        botResult.querySelector('textarea').value = installCommand;
        botResult.querySelector('span').textContent = t('admin.certs.bot.command', 'Installation command');
        botResult.querySelector('button').textContent = t('admin.certs.bot.saveKey', 'Download privkey.pem');
        botResult.querySelector('button').onclick = () => {
            const url = URL.createObjectURL(new Blob([key.value], { type: 'application/x-pem-file' }));
            const link = document.createElement('a');
            link.href = url;
            link.download = 'privkey.pem';
            link.click();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
        };
    }
    let warning = document.getElementById('local-key-revocation-warning');
    if (!warning) {
        warning = document.createElement('p');
        warning.id = 'local-key-revocation-warning';
        warning.className = 'alert alert-warning';
        warning.setAttribute('role', 'alert');
        const hint = dlg.querySelector('.local-key-body > .dialog-hint:not(#local-key-revoked)');
        if (hint) hint.after(warning);
        else dlg.prepend(warning);
    }
    const revoked = document.getElementById('local-key-revoked');
    revoked.hidden = payload.previous_serial_revocation !== 'confirmed';
    revoked.textContent = revoked.hidden ? '' : t('admin.certs.domains.previousRevoked', 'The router revoked the previous certificate.');
    warning.hidden = payload.previous_serial_revocation !== 'pending';
    warning.textContent = warning.hidden ? '' : t('admin.certs.domains.previousRevocationPending', 'The new certificate is ready. Save its private key now. Revocation of the previous certificate is unconfirmed. Check the previous certificate in the issued list and retry its revocation or regenerate the certificate revocation list (CRL).');
    cert.value = payload.cert_pem || '';
    key.value = payload.key_pem || '';
    const hasPq = Boolean(payload.pq_key_pem);
    if (pqBlock) pqBlock.hidden = !hasPq;
    if (pqCert) pqCert.value = hasPq ? (payload.pq_cert_pem || '') : '';
    if (pqKey) pqKey.value = hasPq ? payload.pq_key_pem : '';
    ack.checked = false;
    closeBtn.disabled = true;
    ack.onchange = () => { closeBtn.disabled = !ack.checked; };
    dlg.oncancel = event => {
        event.preventDefault();
        if (ack.checked) closeBtn.click();
    };
    function clearKeyFields() {
        key.value = '';
        cert.value = '';
        if (pqKey) pqKey.value = '';
        if (pqCert) pqCert.value = '';
        if (pqBlock) pqBlock.hidden = true;
    }
    dlg.onclose = () => { if (!dlg.open) clearKeyFields(); };
    closeBtn.onclick = () => {
        clearKeyFields();
        dlg.close();
    };
    if (copyPqCertBtn && pqCert) {
        copyPqCertBtn.onclick = () => {
            navigator.clipboard?.writeText(pqCert.value);
            toast.success(t('admin.certs.domains.pqCertCopied', 'PQ certificate copied'));
        };
    }
    if (copyPqKeyBtn && pqKey) {
        copyPqKeyBtn.onclick = () => {
            navigator.clipboard?.writeText(pqKey.value);
            toast.success(t('admin.certs.domains.pqKeyCopied', 'PQ private key copied - save it now'));
        };
    }
    if (copyCertBtn) {
        copyCertBtn.onclick = () => {
            navigator.clipboard?.writeText(cert.value);
            toast.success(t('admin.certs.domains.certCopied', 'Certificate copied'));
        };
    }
    if (copyKeyBtn) {
        copyKeyBtn.onclick = () => {
            navigator.clipboard?.writeText(key.value);
            toast.success(t('admin.certs.domains.keyCopied', 'Private key copied - save it now'));
        };
    }
    if (!dlg.open) dlg.showModal();
    document.getElementById('local-key-title').focus();
}

function showCertOnlyDialog(payload, downloadBase) {
    const dlg = document.getElementById('custom-cert-dialog');
    if (!dlg) return;
    setupDialogA11y(dlg);
    document.getElementById('custom-cert-pem').value = payload.cert_pem || '';
    document.getElementById('custom-cert-serial').textContent = payload.serial_number || '';
    document.getElementById('custom-cert-cn').textContent = payload.common_name || '';
    document.getElementById('custom-cert-expiry').textContent = formatDate(payload.expiry_date);
    const base = `${downloadBase}/${encodeURIComponent(payload.serial_number)}/download`;
    document.getElementById('custom-cert-download-pem').setAttribute('href', `${base}?fmt=pem&bundle=leaf`);
    document.getElementById('custom-cert-download-chain').setAttribute('href', `${base}?fmt=pem&bundle=chain`);
    document.getElementById('custom-cert-download-fullchain').setAttribute('href', `${base}?fmt=pem&bundle=fullchain`);
    document.getElementById('custom-cert-download-der').setAttribute('href', `${base}?fmt=der`);
    document.getElementById('custom-cert-copy').onclick = async () => {
        try {
            await navigator.clipboard.writeText(payload.cert_pem || '');
            toast.success(t('admin.certs.domains.certCopied', 'Certificate copied'));
        } catch (_) {
            toast.error(t('admin.certs.domains.copyFailed', 'Copy failed - select the text and copy manually'));
        }
    };
    document.getElementById('custom-cert-close').onclick = () => dlg.close();
    dlg.showModal();
}

async function handleLocalIssue(ev) {
    ev.preventDefault();
    const form = ev.target;
    const state = ensureFormState(form);
    state.clearAll();

    const domainField = document.getElementById('local-domain-input');
    const ipField = document.getElementById('local-ip-input');
    const domain = domainField.value.trim().toLowerCase();
    const ip = ipField.value.trim();
    const validity = parseInt(document.getElementById('local-validity-input').value, 10);
    const sansRaw = document.getElementById('local-extra-sans-input').value.trim();
    const autoRenew = document.getElementById('local-auto-renew-input').checked;

    let firstInvalid = null;
    const domainErr = validateLocalDomain(domain);
    if (domainErr) { state.setError(domainField, domainErr); firstInvalid = firstInvalid || domainField; }
    if (ip && !IPV4_RE.test(ip)) { state.setError(ipField, t('admin.certs.domains.invalidIpv4', 'Invalid IPv4 address')); firstInvalid = firstInvalid || ipField; }
    if (!Number.isFinite(validity) || validity < 1 || validity > 100) {
        toast.error(t('admin.certs.domains.validityRange', 'Validity must be between 1 and 100 days'));
        return;
    }
    if (firstInvalid) { firstInvalid.focus(); return; }

    const extraSans = splitCsv(sansRaw);
    for (const s of extraSans) {
        const e = validateLocalDomain(s);
        if (e) { toast.error(t('admin.certs.domains.extraSanError', 'Extra SAN {san}: {error}', { san: s, error: e })); return; }
    }
    if (!autoRenew) {
        const ok = window.confirm(
            t('admin.certs.domains.autoRenewOffConfirm', 'Auto-renew is off. The certificate will expire in {days} days and you will need to renew it manually. Continue?', { days: validity })
        );
        if (!ok) return;
    }

    const algoChoice = readAlgoChoice(form);

    const installCommand = form.querySelector('[data-bot-command]')?.value || '';
    state.setBusy(true, t('admin.certs.domains.issuing', 'Issuing…'));
    try {
        const requestBody = {
            domain, ip: ip || null, validity_days: validity, extra_sans: extraSans, auto_renew: autoRenew,
            signature_algorithm: algoChoice.signatureAlgorithm,
        };
        if (algoChoice.classicalKeyAlgo) {
            requestBody.classical_key_algo = algoChoice.classicalKeyAlgo;
        }
        const result = await apiFetch('/issue', {
            base: LOCAL_BASE,
            method: 'POST',
            body: JSON.stringify(requestBody),
        });
        toast.success(t('admin.certs.domains.issuedWithSerial', 'Issued cert for {name} (serial {serial})', { name: result.common_name, serial: result.serial_number }));
        showKeyDialog(result, installCommand);
        invalidateDomainsCache();
        await loadLocalList();
        form.reset();
        form.querySelector('[data-bot-os]')?.dispatchEvent(new Event('change'));
        document.getElementById('local-validity-input').value = '47';
        document.getElementById('local-auto-renew-input').checked = true;
        if (busRef) busRef.emit('cert:issued', { kind: 'local', serial: result.serial_number });
    } catch (e) {
        if (e.detail && state.applyServerErrors(e.detail)) {
            toast.error(e.message);
        } else {
            toast.error(e.message);
        }
    } finally {
        state.setBusy(false);
    }
}

function openLocalActions(row) {
    const dlg = document.getElementById('local-actions-dialog');
    const { domain, serial } = row.dataset;
    setLocalSheetStep(dlg, 'menu');
    dlg.oncancel = null;
    dlg.querySelector('h3').textContent = t('devices.action.menu_label', 'Actions for {name}', { name: domain });
    const setup = dlg.querySelector('[data-bot-record]');
    setup.hidden = !row.dataset.botAlgo;
    setup.open = false;
    setup.querySelector('summary').textContent = t('admin.certs.bot.title', 'Automatic certificate installation');
    if (!setup.hidden) mountBotSetup(setup.querySelector('div'), () => ({
        domain, algorithm: row.dataset.botAlgo, enabled: true,
    }));
    const addressSection = dlg.querySelector('.local-cert-address');
    addressSection.open = false;
    addressSection.querySelector('summary').textContent = t('admin.certs.domains.changeIp', 'Edit DNS address');
    bindAddressForm(addressSection.querySelector('form'), row);
    const renew = dlg.querySelector('.js-renew');
    renew.textContent = t('admin.certs.domains.renewWithNewKey', 'Renew with a new key');
    renew.disabled = !serial;
    const confirm = dlg.querySelector('.js-renew-confirm');
    const cancel = dlg.querySelector('.js-renew-cancel');
    const status = dlg.querySelector('.js-renew-status');
    renew.onclick = () => {
        dlg.querySelector('.js-renew-warning').textContent = t('admin.certs.domains.replaceWarning', 'Renew {name} with a new private key? The router will issue a new certificate and request revocation of the previous one. Install the new certificate and key on the server.', { name: domain });
        confirm.textContent = t('admin.certs.domains.replaceConfirm', 'Renew and revoke previous certificate');
        status.textContent = '';
        confirm.disabled = cancel.disabled = false;
        setLocalSheetStep(dlg, 'confirm');
        cancel.focus();
    };
    cancel.onclick = () => {
        setLocalSheetStep(dlg, 'menu');
        renew.focus();
    };
    confirm.onclick = async () => {
        if (confirm.disabled) return;
        confirm.disabled = cancel.disabled = true;
        dlg.oncancel = event => event.preventDefault();
        status.textContent = t('admin.certs.domains.replacing', 'Renewing certificate…');
        try {
            await handleLocalRenew(serial);
        } catch (e) {
            if (dlg.dataset.configSheet === 'wide') return;
            status.textContent = e.message;
            confirm.disabled = cancel.disabled = false;
            dlg.oncancel = null;
            cancel.focus();
        }
    };
    const downloads = dlg.querySelector('.local-cert-downloads');
    downloads.hidden = !serial;
    downloads.open = false;
    downloads.querySelector('summary').textContent = t('admin.certs.domains.download', 'Download');
    for (const link of downloads.querySelectorAll('a')) {
        if (serial) link.href = `${LOCAL_BASE}/${encodeURIComponent(serial)}/download?${link.dataset.query}`;
        else link.removeAttribute('href');
    }
    const revoke = dlg.querySelector('.js-revoke');
    revoke.disabled = !serial;
    revoke.onclick = () => { dlg.close(); openLocalRevokeDialog(domain, serial); };
    dlg.querySelector('.js-close').onclick = () => dlg.close();
    dlg.showModal();
}

function bindAddressForm(form, row) {
    const input = form.elements.address;
    const save = form.querySelector('button');
    const status = form.querySelector('[role="status"]');
    let previous = row.dataset.ip || '';
    input.value = previous;
    input.disabled = false;
    input.removeAttribute('aria-invalid');
    save.disabled = true;
    status.textContent = '';
    input.oninput = () => {
        input.removeAttribute('aria-invalid');
        status.textContent = '';
        save.disabled = input.value.trim() === previous;
    };
    async function submit(event) {
        event.preventDefault();
        const address = input.value.trim();
        if (input.disabled || address === previous) return;
        if (!IPV4_RE.test(address)) {
            input.setAttribute('aria-invalid', 'true');
            status.textContent = t('admin.certs.domains.invalidIpv4', 'Invalid IPv4 address');
            input.focus();
            return;
        }
        input.disabled = save.disabled = true;
        try {
            await apiFetch(`/records/${encodeURIComponent(row.dataset.recordId)}/address`, {
                base: LOCAL_BASE,
                method: 'PATCH',
                body: JSON.stringify({ previous_ip: previous || null, ip: address }),
            });
            previous = row.dataset.ip = address;
            if (form.onsubmit === submit) {
                input.value = address;
                status.textContent = t('admin.certs.domains.ipSaved', 'DNS address saved.');
            }
            invalidateDomainsCache();
            await loadLocalList();
        } catch (e) {
            if (form.onsubmit === submit) status.textContent = e.message;
        } finally {
            if (form.onsubmit === submit) {
                input.disabled = false;
                save.disabled = input.value.trim() === previous;
            }
        }
    }
    form.onsubmit = submit;
}

async function handleLocalRenew(serial) {
    if (!serial) return;
    const result = await apiFetch(`/renew/${encodeURIComponent(serial)}`, {
        base: LOCAL_BASE,
        method: 'POST',
        body: JSON.stringify({ revoke_old: true }),
    });
    if (result.previous_serial_revocation === 'pending') {
        toast.warning(t('admin.certs.domains.previousRevocationPending', 'The new certificate is ready. Save its private key now. Revocation of the previous certificate is unconfirmed. Check the previous certificate in the issued list and retry its revocation or regenerate the certificate revocation list (CRL).'));
    } else {
        toast.success(t('admin.certs.domains.renewed', 'Renewed {name} (new serial {serial})', { name: result.common_name, serial: result.serial_number }));
    }
    showKeyDialog(result);
    invalidateDomainsCache();
    await loadLocalList();
    if (busRef) busRef.emit('cert:issued', { kind: 'local-renew', serial: result.serial_number });
}

async function handleLocalImport(ev) {
    ev.preventDefault();
    const form = ev.target;
    const state = ensureFormState(form);
    state.clearAll();

    const fileInput = document.getElementById('local-import-file');
    const ipField = document.getElementById('local-import-ip');
    const file = fileInput.files && fileInput.files[0];
    if (!file) { toast.error(t('admin.certs.domains.chooseCertFile', 'Choose a self-signed certificate file')); return; }
    if (file.size > 16 * 1024) { toast.error(t('admin.certs.domains.certFileTooLarge', 'Certificate file too large (max 16 KiB)')); return; }
    const ip = ipField.value.trim();
    if (!IPV4_RE.test(ip)) { state.setError(ipField, t('admin.certs.domains.invalidIpv4', 'Invalid IPv4 address')); ipField.focus(); return; }
    const validity = parseInt(document.getElementById('local-import-validity').value, 10);
    if (!Number.isFinite(validity) || validity < 1 || validity > 100) {
        toast.error(t('admin.certs.domains.validityRange', 'Validity must be between 1 and 100 days'));
        return;
    }
    const extraSans = splitCsv(document.getElementById('local-import-sans').value);
    for (const s of extraSans) {
        const e = validateLocalDomain(s);
        if (e) { toast.error(t('admin.certs.domains.extraSanError', 'Extra SAN {san}: {error}', { san: s, error: e })); return; }
    }

    const fd = new FormData();
    fd.append('cert_file', file);
    fd.append('ip', ip);
    fd.append('validity_days', String(validity));
    fd.append('extra_sans', extraSans.join(','));

    state.setBusy(true, t('admin.certs.domains.signing', 'Signing…'));
    try {
        const result = await apiPostMultipart('/import-sign', fd, { base: LOCAL_BASE });
        toast.success(t('admin.certs.domains.imported', 'Imported and re-signed cert for {name} (serial {serial})', { name: result.common_name, serial: result.serial_number }));
        showCertOnlyDialog(result, LOCAL_BASE);
        invalidateDomainsCache();
        await loadLocalList();
        form.reset();
        document.getElementById('local-import-validity').value = '47';
        if (busRef) busRef.emit('cert:issued', { kind: 'local-import', serial: result.serial_number });
    } catch (e) {
        toast.error(e.message);
    } finally {
        state.setBusy(false);
    }
}

function openLocalRevokeDialog(domain, serial) {
    const dlg = document.getElementById('local-revoke-dialog');
    if (!dlg) return;
    setupDialogA11y(dlg);
    document.getElementById('local-revoke-domain').textContent = domain || '';
    document.getElementById('local-revoke-serial').textContent = serial || '';
    document.getElementById('local-revoke-keep-dns').checked = false;
    document.getElementById('local-revoke-cancel').onclick = () => dlg.close();
    document.getElementById('local-revoke-confirm').onclick = async () => {
        const reason = document.getElementById('local-revoke-reason').value;
        const keepDns = document.getElementById('local-revoke-keep-dns').checked;
        const params = new URLSearchParams({
            also_remove_dns_record: keepDns ? 'false' : 'true',
            reason,
        });
        try {
            await apiFetch(`/${encodeURIComponent(serial)}?${params.toString()}`, {
                base: LOCAL_BASE,
                method: 'DELETE',
            });
            toast.success(t('admin.certs.domains.revoked', 'Revoked {domain}', { domain }));
            dlg.close();
            invalidateDomainsCache();
            await loadLocalList();
            if (busRef) busRef.emit('cert:revoked', { kind: 'local', serial });
        } catch (e) {
            toast.error(e.message);
        }
    };
    dlg.showModal();
}

async function handleCustomIssue(ev) {
    ev.preventDefault();
    const form = ev.target;
    const state = ensureFormState(form);
    state.clearAll();

    const fqdnField = document.getElementById('custom-issue-domain');
    const domain = fqdnField.value.trim();
    const sansRaw = document.getElementById('custom-issue-sans').value;
    const ipsRaw = document.getElementById('custom-issue-ips').value;
    const validity = parseInt(document.getElementById('custom-issue-validity').value, 10) || 47;
    const registerDns = document.getElementById('custom-issue-register-dns').checked;
    const registerDnsIp = document.getElementById('custom-issue-register-dns-ip').value.trim();

    const fqdnErr = validateFqdn(domain);
    if (fqdnErr) { state.setError(fqdnField, fqdnErr); fqdnField.focus(); return; }
    const sanDomains = splitCsv(sansRaw);
    for (const d of sanDomains) {
        const e = validateFqdn(d);
        if (e) { toast.error(t('admin.certs.domains.sanError', 'SAN "{san}": {error}', { san: d, error: e })); return; }
    }
    if (registerDns) {
        if (!registerDnsIp) { toast.error(t('admin.certs.domains.registerDnsIpRequired', 'IPv4 is required when "Register local A-record" is enabled')); return; }
        if (!IPV4_RE.test(registerDnsIp)) { toast.error(t('admin.certs.domains.invalidIpv4Value', 'Invalid IPv4: {ip}', { ip: registerDnsIp })); return; }
    }

    const algoChoice = readAlgoChoice(form);

    const requestBody = {
        domain,
        san_domains: sanDomains,
        san_ips: splitCsv(ipsRaw),
        validity_days: validity,
        register_dns: registerDns,
        signature_algorithm: algoChoice.signatureAlgorithm,
    };
    if (registerDns) requestBody.register_dns_ip = registerDnsIp;
    if (algoChoice.classicalKeyAlgo) {
        requestBody.classical_key_algo = algoChoice.classicalKeyAlgo;
    }

    state.setBusy(true, t('admin.certs.domains.issuing', 'Issuing…'));
    try {
        const payload = await apiFetch('/issue', {
            base: CUSTOM_BASE,
            method: 'POST',
            body: JSON.stringify(requestBody),
        });
        toast.success(t('admin.certs.domains.issued', 'Issued cert for {name}', { name: payload.common_name }));
        if (payload.dns_warning) toast.warning(payload.dns_warning);
        showKeyDialog(payload);
        invalidateDomainsCache();
        form.reset();
        document.getElementById('custom-issue-validity').value = 47;
        document.getElementById('custom-issue-register-dns-ip-field').hidden = true;
        if (busRef) busRef.emit('cert:issued', { kind: 'custom', serial: payload.serial_number });
    } catch (e) {
        toast.error(e.message);
    } finally {
        state.setBusy(false);
    }
}

async function handleCustomSignCsr(ev) {
    ev.preventDefault();
    const form = ev.target;
    const state = ensureFormState(form);
    state.clearAll();

    const fileInput = document.getElementById('custom-csr-file');
    const file = fileInput.files && fileInput.files[0];
    if (!file) { toast.error(t('admin.certs.domains.chooseCsrFile', 'Choose a CSR file')); return; }
    if (file.size > 16 * 1024) { toast.error(t('admin.certs.domains.csrFileTooLarge', 'CSR file too large (max 16 KiB)')); return; }
    const validity = parseInt(document.getElementById('custom-csr-validity').value, 10) || 47;

    const algoChoice = readAlgoChoice(form);

    const fd = new FormData();
    fd.append('csr_file', file);
    fd.append('validity_days', String(validity));
    fd.append('signature_algorithm', algoChoice.signatureAlgorithm);

    state.setBusy(true, t('admin.certs.domains.signing', 'Signing…'));
    try {
        const payload = await apiPostMultipart('/sign-csr', fd, { base: CUSTOM_BASE });
        toast.success(t('admin.certs.domains.csrSigned', 'Signed CSR for {name}', { name: payload.common_name }));
        showCertOnlyDialog(payload, CUSTOM_BASE);
        invalidateDomainsCache();
        form.reset();
        document.getElementById('custom-csr-validity').value = 47;
        if (busRef) busRef.emit('cert:issued', { kind: 'custom-csr', serial: payload.serial_number });
    } catch (e) {
        toast.error(e.message);
    } finally {
        state.setBusy(false);
    }
}

function setupCustomDnsToggle() {
    const cb = document.getElementById('custom-issue-register-dns');
    const field = document.getElementById('custom-issue-register-dns-ip-field');
    if (!cb || !field) return;
    const sync = () => { field.hidden = !cb.checked; };
    cb.addEventListener('change', sync);
    sync();
}

function readAlgoChoice(form) {
    const sigRadio = form.querySelector('input[name="signature_algorithm"]:checked');
    const signatureAlgorithm = (sigRadio && sigRadio.value) || 'classical';
    const keySelect = form.querySelector('select[name="classical_key_algo"]');
    const classicalKeyAlgo = (keySelect && keySelect.value) || null;
    return { signatureAlgorithm, classicalKeyAlgo };
}

function setupAlgoFieldsetVisibility(form) {
    if (!form) return;
    const fieldset = form.querySelector('.cert-algo-fieldset');
    const keyField = form.querySelector('.cert-algo-classical-key');
    if (!fieldset || !keyField) return;
    const sync = () => {
        const choice = readAlgoChoice(form);
        keyField.hidden = choice.signatureAlgorithm === 'pq';
    };
    fieldset.addEventListener('change', sync);
    sync();
}

function wireOnce() {
    const _root = _panelToWire('tab-domains');
    if (!_root) return;

    wireSubTabs(
        '#local-domains-card .tab-bar',
        ['local-tab-issue-btn', 'local-tab-import-btn'],
        ['local-tab-issue', 'local-tab-import'],
    );
    wireSubTabs(
        '#custom-domains-card .tab-bar',
        ['custom-tab-issue-btn', 'custom-tab-csr-btn'],
        ['custom-tab-issue', 'custom-tab-csr'],
    );

    const localForm = document.getElementById('local-domain-form');
    if (localForm) {
        const render = mountBotSetup(localForm.querySelector('[data-bot-form]'), () => ({
            domain: localForm.elements.domain.value.trim().toLowerCase(),
            algorithm: readAlgoChoice(localForm).signatureAlgorithm,
            enabled: localForm.elements.auto_renew.checked,
        }));
        if (render) localForm.addEventListener('input', render);
    }
    document.getElementById('local-domain-form')?.addEventListener('submit', handleLocalIssue);
    document.getElementById('local-import-form')?.addEventListener('submit', handleLocalImport);
    document.getElementById('local-domain-list-container')?.addEventListener('click', (ev) => {
        const tr = ev.target.closest('tr[data-record-id]');
        if (!tr) return;
        if (ev.target.closest('.js-cert-actions')) openLocalActions(tr);
    });

    document.getElementById('custom-issue-form')?.addEventListener('submit', handleCustomIssue);
    document.getElementById('custom-csr-form')?.addEventListener('submit', handleCustomSignCsr);
    setupCustomDnsToggle();
    setupAlgoFieldsetVisibility(document.getElementById('local-domain-form'));
    setupAlgoFieldsetVisibility(document.getElementById('custom-issue-form'));
    setupAlgoFieldsetVisibility(document.getElementById('custom-csr-form'));

    _root.dataset.certWired = '1';
}

export default {
    async activate(ctx) {
        busRef = (ctx && ctx.bus) || null;
        wireOnce();
        if (!ctx?.signal?.aborted && ctx?.linkedSubTab?.isConnected) {
            ctx.linkedSubTab.click();
        }
        await loadLocalList(ctx && ctx.signal);
    },
    async refresh(ctx) {
        await loadLocalList(ctx && ctx.signal);
    },
};
