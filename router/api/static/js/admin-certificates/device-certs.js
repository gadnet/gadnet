import { apiFetch, esc, formatDate, splitCsv, toast, t } from './shared.js';

const BASE = '/device-service';
let lastIssued = null;

function saveBlob(filename, data, type) {
    const blob = data instanceof Blob ? data : new Blob([data], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
}

async function loadDevices(signal) {
    const select = document.getElementById('device-cert-mac');
    if (!select || select.dataset.loaded === '1') return;
    try {
        const data = await apiFetch('/devices?limit=1000', { base: '/admin/api', signal });
        const devices = (data && (data.devices || data.data)) || [];
        devices
            .map(d => ({
                mac: (d.mac_address || d.mac || '').toLowerCase(),
                name: d.name || d.hostname || '',
                ip: d.ip_address || d.ip || '',
            }))
            .filter(d => d.mac)
            .sort((a, b) => a.name.localeCompare(b.name))
            .forEach(d => {
                const opt = document.createElement('option');
                opt.value = d.mac;
                opt.textContent = [d.name, d.ip, d.mac].filter(Boolean).join(' - ');
                select.appendChild(opt);
            });
        select.dataset.loaded = '1';
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        toast.error(t('certs.device.devices_failed', 'Could not load the device list'));
    }
}

function statusLabel(status) {
    if (status === 'active') return t('certs.device.status.active', 'active');
    if (status === 'revoked') return t('certs.device.status.revoked', 'revoked');
    if (status === 'expired') return t('certs.device.status.expired', 'expired');
    return status || '';
}

function renderTable(data) {
    const box = document.getElementById('device-cert-table');
    const disabled = document.getElementById('device-certs-disabled');
    const submit = document.getElementById('btn-issue-device-cert');
    if (disabled) disabled.hidden = !!(data && data.enabled);
    if (submit) submit.disabled = !(data && data.enabled);
    if (!box) return;
    const rows = (data && data.certificates) || [];
    if (!rows.length) {
        box.innerHTML = `<p class="form-hint">${esc(t('certs.device.none', 'No device certificates issued yet.'))}</p>`;
        return;
    }
    const head = [
        t('certs.device.col.name', 'Name'),
        t('certs.device.col.device', 'Device'),
        t('certs.device.col.purpose', 'Purpose'),
        t('certs.device.col.expires', 'Expires'),
        t('certs.device.col.status', 'Status'),
        '',
    ].map(h => `<th scope="col">${esc(h)}</th>`).join('');
    const body = rows.map(r => {
        const serial = esc(r.serial_number);
        const active = r.status === 'active';
        return `<tr>
            <td>${esc(r.common_name || '')}</td>
            <td><code>${esc(r.device_mac || '')}</code></td>
            <td>${esc(r.profile || '')}</td>
            <td>${esc(formatDate(r.expiry_date))}</td>
            <td>${esc(statusLabel(r.status))}</td>
            <td>
                <a class="btn btn-secondary btn-sm" href="/admin/api/certificates${BASE}/${serial}/download?bundle=fullchain">${esc(t('certs.device.download', 'Download'))}</a>
                ${active ? `<button type="button" class="btn btn-danger btn-sm" data-revoke-serial="${serial}">${esc(t('certs.device.revoke', 'Revoke'))}</button>` : ''}
            </td>
        </tr>`;
    }).join('');
    box.innerHTML = `<table class="data-table"><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`;
}

async function loadList(signal) {
    try {
        renderTable(await apiFetch(BASE, { signal }));
    } catch (e) {
        if (e && e.name === 'AbortError') return;
        toast.error(t('certs.device.list_failed', 'Could not load device certificates'));
    }
}

function syncKeyFields() {
    const mode = document.getElementById('device-cert-key-format').value;
    document.getElementById('device-cert-passphrase-field').hidden = mode !== 'p12';
    document.getElementById('device-cert-csr-field').hidden = mode !== 'csr';
}

function clearSecret() {
    if (lastIssued) {
        lastIssued.key_pem = null;
        lastIssued.p12_b64 = null;
    }
    lastIssued = null;
    const box = document.getElementById('device-cert-result');
    if (box) box.hidden = true;
}

let leaveHooked = false;
function hookPageLeave() {
    if (leaveHooked) return;
    leaveHooked = true;
    window.addEventListener('pagehide', clearSecret);
    document.addEventListener('visibilitychange', () => {
        if (!document.getElementById('device-cert-result')) clearSecret();
    });
}

function showResult(res) {
    lastIssued = res;
    const box = document.getElementById('device-cert-result');
    const summary = document.getElementById('device-cert-result-summary');
    const warnings = document.getElementById('device-cert-result-warnings');
    const keyBtn = document.getElementById('btn-device-cert-dl-key');
    summary.textContent = t('certs.device.summary', '{name} ({profile}), serial {serial}, expires {expires}. CRL: {crl}', {
        name: res.common_name,
        profile: res.profile,
        serial: res.serial_number,
        expires: formatDate(res.expiry_date),
        crl: res.crl_url,
    });
    warnings.innerHTML = (res.warnings || []).map(w => `<li>${esc(w)}</li>`).join('');
    keyBtn.hidden = !(res.key_pem || res.p12_b64);
    box.hidden = false;
}

function wire() {
    const form = document.getElementById('device-cert-form');
    if (!form || form.dataset.certWired === '1') return;
    form.dataset.certWired = '1';

    document.getElementById('device-cert-key-format').addEventListener('change', syncKeyFields);
    syncKeyFields();

    form.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const err = document.getElementById('device-cert-error');
        err.hidden = true;
        const mode = document.getElementById('device-cert-key-format').value;
        const payload = {
            device_mac: document.getElementById('device-cert-mac').value,
            profile: document.getElementById('device-cert-profile').value,
            hostname: document.getElementById('device-cert-hostname').value.trim() || null,
            extra_dns_names: splitCsv(document.getElementById('device-cert-extra').value),
            include_device_ip: document.getElementById('device-cert-include-ip').checked,
            validity_days: Number(document.getElementById('device-cert-validity').value) || 47,
        };
        if (mode === 'csr') {
            payload.csr_pem = document.getElementById('device-cert-csr').value.trim();
        } else {
            payload.key_format = mode;
            if (mode === 'p12') payload.p12_passphrase = document.getElementById('device-cert-passphrase').value;
        }
        try {
            const res = await apiFetch(`${BASE}/issue`, { method: 'POST', body: JSON.stringify(payload) });
            document.getElementById('device-cert-passphrase').value = '';
            showResult(res);
            toast.success(t('certs.device.issued', 'Device certificate issued'));
            await loadList();
        } catch (e) {
            err.textContent = (e && e.message) || t('certs.device.issue_failed', 'Issuing the certificate failed');
            err.hidden = false;
        }
    });

    document.getElementById('btn-device-cert-dl-cert').addEventListener('click', () => {
        if (lastIssued) saveBlob(`${lastIssued.common_name}.chain.pem`, lastIssued.cert_pem + lastIssued.ca_chain_pem, 'application/x-pem-file');
    });
    document.getElementById('btn-device-cert-dl-ca').addEventListener('click', () => {
        if (lastIssued) saveBlob('gadnet-ca-chain.pem', lastIssued.ca_chain_pem, 'application/x-pem-file');
    });
    document.getElementById('btn-device-cert-dl-key').addEventListener('click', () => {
        if (!lastIssued) return;
        if (lastIssued.p12_b64) {
            saveBlob(`${lastIssued.common_name}.p12`, new Blob([b64ToBytes(lastIssued.p12_b64)], { type: 'application/x-pkcs12' }));
        } else if (lastIssued.key_pem) {
            saveBlob(`${lastIssued.common_name}.key.pem`, lastIssued.key_pem, 'application/x-pem-file');
        }
        lastIssued.key_pem = null;
        lastIssued.p12_b64 = null;
        document.getElementById('btn-device-cert-dl-key').hidden = true;
    });

    document.getElementById('device-cert-table').addEventListener('click', async (ev) => {
        const btn = ev.target.closest('[data-revoke-serial]');
        if (!btn) return;
        const serial = btn.dataset.revokeSerial;
        if (!window.confirm(t('certs.device.revoke_confirm', 'Revoke this certificate? Devices that check the CRL will refuse it.'))) return;
        try {
            await apiFetch(`${BASE}/${encodeURIComponent(serial)}`, { method: 'DELETE' });
            toast.success(t('certs.device.revoked', 'Certificate revoked'));
            await loadList();
        } catch (e) {
            toast.error((e && e.message) || t('certs.device.revoke_failed', 'Revocation failed'));
        }
    });
}

export default {
    async activate(ctx) {
        clearSecret();
        hookPageLeave();
        wire();
        const signal = ctx && ctx.signal;
        await Promise.all([loadDevices(signal), loadList(signal)]);
    },
    async refresh(ctx) {
        await loadList(ctx && ctx.signal);
    },
};
