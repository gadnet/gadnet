(function () {
    'use strict';

    const EXPORT_PATH = '/gdpr/export';
    const ERASE_PATH = '/gdpr/erase';

    let pageSignal;
    let lastExport = null;
    let lastSubject = null;
    let lastReceipt = null;

    function el(id) { return document.getElementById(id); }

    function _(key, fallback) {
        if (typeof window.t === 'function') {
            const translated = window.t(key);
            if (translated && translated !== key) return translated;
        }
        return fallback;
    }

    function announce(text) {
        const live = el('privacy-live');
        if (live) live.textContent = text;
    }

    function showError(message) {
        const box = el('privacy-error');
        if (!box) return;
        box.textContent = message || '';
        box.classList.toggle('hidden', !message);
        if (message) announce(message);
    }

    function setField(root, field, value) {
        const node = root && root.querySelector('[data-field="' + field + '"]');
        if (node) node.textContent = (value === 0 ? '0' : value) || '—';
    }

    function fmtWhen(iso) {
        if (!iso) return '—';
        const fmt = window.GadnetFormat;
        if (fmt && typeof fmt.dateTime === 'function') return fmt.dateTime(iso);
        try { return new Date(iso).toLocaleString(); } catch (_e) { return String(iso); }
    }

    function renderValue(value) {
        if (value === null || value === undefined) return '';
        if (typeof value === 'object') {
            try { return JSON.stringify(value); } catch (_e) { return String(value); }
        }
        return String(value);
    }

    function downloadJson(payload, filename) {
        const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = filename;
        anchor.rel = 'noopener';
        document.body.appendChild(anchor);
        anchor.click();
        document.body.removeChild(anchor);
        setTimeout(function () { URL.revokeObjectURL(url); }, 0);
    }

    function subjectFromForm() {
        const kind = el('subject-kind') ? el('subject-kind').value : 'mac';
        const raw = el('subject-value') ? el('subject-value').value.trim() : '';
        if (!raw) return null;
        const body = {};
        body[kind] = raw;
        return body;
    }

    function subjectLabel(subject) {
        if (!subject) return '';
        return subject.username || subject.mac || subject.email
            || subject.device_uuid || subject.cert_serial || 'subject';
    }

    function safeFilePart(text) {
        return String(text || 'subject').replace(/[^A-Za-z0-9._-]+/g, '-').slice(0, 60);
    }

    async function lookup(event) {
        if (event) event.preventDefault();
        showError('');

        const body = subjectFromForm();
        if (!body) {
            showError(_('privacy.needIdentifier', 'Enter an identifier first.'));
            return;
        }

        const button = el('privacy-lookup-btn');
        const original = button ? button.textContent : '';
        if (button) { button.disabled = true; button.textContent = _('privacy.searching', 'Searching…'); }

        try {
            const payload = await window.APIClient.post(EXPORT_PATH, body, { signal: pageSignal });
            lastExport = payload;
            lastSubject = payload && payload.subject;
            renderExport(payload);
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            lastExport = null;
            lastSubject = null;
            if (el('privacy-result')) el('privacy-result').hidden = true;
            if (el('privacy-erase')) el('privacy-erase').hidden = true;
            const status = error && error.status;
            showError(status === 404
                ? _('privacy.notFound', 'No data found for that identifier.')
                : (window.extractError ? window.extractError(error).message : String(error)));
        } finally {
            if (button) { button.disabled = false; button.textContent = original; }
        }
    }

    function renderExport(payload) {
        const section = el('privacy-result');
        const facts = el('privacy-subject-facts');
        const tbody = el('privacy-records-body');
        if (!section || !tbody) return;

        const subject = (payload && payload.subject) || {};
        const records = (payload && payload.records) || {};
        const keys = Object.keys(records);

        setField(facts, 'records', String(keys.length));
        setField(facts, 'username', subject.username);
        setField(facts, 'mac', subject.mac);
        setField(facts, 'device_uuid', subject.device_uuid);
        setField(facts, 'generated_at', fmtWhen(payload && payload.generated_at));

        const integrity = el('privacy-integrity');
        if (integrity) {
            integrity.textContent = (payload && payload.integrity
                && payload.integrity.hmac_sha256) || '—';
        }

        tbody.replaceChildren();
        keys.sort().forEach(function (key) {
            const row = document.createElement('tr');
            const keyCell = document.createElement('td');
            keyCell.textContent = key;
            const valueCell = document.createElement('td');
            valueCell.textContent = renderValue(records[key]);
            row.appendChild(keyCell);
            row.appendChild(valueCell);
            tbody.appendChild(row);
        });

        section.hidden = false;
        if (el('privacy-erase')) el('privacy-erase').hidden = false;
        if (el('privacy-erase-result')) el('privacy-erase-result').hidden = true;

        announce(_('privacy.found', '{n} records found')
            .replace('{n}', String(keys.length)));
    }

    function downloadExport() {
        if (!lastExport) return;
        downloadJson(lastExport,
            'gadnet-art15-' + safeFilePart(subjectLabel(lastSubject)) + '.json');
    }

    function eraseModeHint() {
        const select = el('erase-mode');
        const hint = el('erase-mode-hint');
        if (!select || !hint) return;
        hint.textContent = select.value === 'pseudonymize'
            ? _('privacy.hintPseudonymize',
                'Records stay in place with personal fields stripped, so references from the audit trail keep resolving.')
            : _('privacy.hintDelete',
                'Records are removed outright. Encrypted files belonging to the subject are securely deleted too.');
    }

    async function erase() {
        showError('');
        if (!lastSubject) return;

        const confirmed = window.confirm(_('privacy.confirmErase',
            'Erase all data for {subject}? This cannot be undone.')
            .replace('{subject}', subjectLabel(lastSubject)));
        if (!confirmed) return;

        const body = subjectFromForm() || {};
        body.mode = el('erase-mode') ? el('erase-mode').value : 'delete';

        const button = el('privacy-erase-btn');
        const original = button ? button.textContent : '';
        if (button) { button.disabled = true; button.textContent = _('privacy.erasing', 'Erasing…'); }

        try {
            const manifest = await window.APIClient.post(ERASE_PATH, body, { signal: pageSignal });
            lastReceipt = manifest;
            renderReceipt(manifest);
            if (window.Toast) {
                window.Toast.success(_('privacy.erased', 'Subject data erased'));
            }
        } catch (error) {
            if (error && error.name === 'AbortError') return;
            showError(window.extractError ? window.extractError(error).message : String(error));
        } finally {
            if (button) { button.disabled = false; button.textContent = original; }
        }
    }

    function renderReceipt(manifest) {
        const box = el('privacy-erase-result');
        if (!box || !manifest) return;

        const deleted = manifest.deleted || [];
        const pseudonymized = manifest.pseudonymized || [];
        const failed = manifest.failed || [];

        setField(box, 'mode', manifest.mode);
        setField(box, 'deleted', String(deleted.length));
        setField(box, 'pseudonymized', String(pseudonymized.length));
        setField(box, 'failed', String(failed.length));
        setField(box, 'executed_at', fmtWhen(manifest.executed_at));

        const basis = el('privacy-legal-basis');
        if (basis) basis.textContent = manifest.legal_basis || '';

        const retained = el('privacy-retained');
        const categories = manifest.retained_categories || [];
        if (retained) {
            retained.hidden = categories.length === 0;
            retained.textContent = _('privacy.retained', 'Retained under Art. 17(3)(b): {items}')
                .replace('{items}', categories.join(', '));
        }

        box.hidden = false;
        announce(_('privacy.erasedAnnounce', 'Erasure complete: {n} records removed')
            .replace('{n}', String(deleted.length + pseudonymized.length)));
    }

    function downloadReceipt() {
        if (!lastReceipt) return;
        downloadJson(lastReceipt,
            'gadnet-art17-' + safeFilePart(subjectLabel(lastSubject)) + '.json');
    }

    function init(ctx) {
        pageSignal = ctx && ctx.signal;
        lastExport = null;
        lastSubject = null;
        lastReceipt = null;

        const form = el('privacy-subject-form');
        if (!form) return;

        form.addEventListener('submit', lookup);

        const kind = el('subject-kind');
        if (kind) {
            kind.addEventListener('change', function () {
                const placeholders = {
                    mac: 'aa:bb:cc:dd:ee:ff',
                    user: 'admin',
                    email: 'someone@example.com',
                    device_uuid: '3f2b…',
                    cert_serial: '1A2B3C…'
                };
                const input = el('subject-value');
                if (input) input.placeholder = placeholders[kind.value] || '';
            });
        }

        const download = el('privacy-download-btn');
        if (download) download.addEventListener('click', downloadExport);

        const eraseBtn = el('privacy-erase-btn');
        if (eraseBtn) eraseBtn.addEventListener('click', erase);

        const receipt = el('privacy-receipt-btn');
        if (receipt) receipt.addEventListener('click', downloadReceipt);

        const mode = el('erase-mode');
        if (mode) mode.addEventListener('change', eraseModeHint);
        eraseModeHint();
    }

    if (window.registerPageBootstrap) {
        window.registerPageBootstrap('privacy', init);
    } else if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () { init({}); });
    } else {
        init({});
    }
})();
