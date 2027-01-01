'use strict';

(function () {
    if (window.GadnetStepUp) return;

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

    function readCsrfToken() {
        const cookie = document.cookie.match(/(?:^|;\s*)__Host-csrf_token=([^;]+)/)
            || document.cookie.match(/(?:^|;\s*)csrf_token=([^;]+)/);
        if (cookie) return decodeURIComponent(cookie[1]);
        const input = document.getElementById('csrf-token');
        return input ? input.value : '';
    }

    function confirmDialog(message, confirmLabel, titleText, danger) {
        return new Promise((resolve) => {
            const dialog = document.createElement('dialog');
            dialog.className = 'modal step-up-dialog';
            const titleId = 'step-up-title-' + Math.random().toString(36).slice(2, 8);
            dialog.setAttribute('aria-labelledby', titleId);
            const content = document.createElement('div');
            content.className = 'modal-content card-glass';
            const header = document.createElement('div');
            header.className = 'modal-header';
            const title = document.createElement('h2');
            title.id = titleId;
            title.textContent = titleText || tr('stepUp.title', 'Confirm it is you');
            header.appendChild(title);
            const body = document.createElement('div');
            body.className = 'modal-body';
            const text = document.createElement('p');
            text.textContent = message;
            body.appendChild(text);
            const footer = document.createElement('div');
            footer.className = 'modal-footer';
            const cancel = document.createElement('button');
            cancel.type = 'button';
            cancel.className = 'btn btn-secondary';
            cancel.textContent = tr('action.cancel', 'Cancel');
            const ok = document.createElement('button');
            ok.type = 'button';
            ok.className = danger ? 'btn btn-danger' : 'btn btn-primary';
            ok.textContent = confirmLabel;
            footer.append(cancel, ok);
            content.append(header, body, footer);
            dialog.appendChild(content);
            let answer = false;
            ok.addEventListener('click', () => { answer = true; dialog.close(); });
            cancel.addEventListener('click', () => dialog.close());
            dialog.addEventListener('click', (event) => { if (event.target === dialog) dialog.close(); });
            dialog.addEventListener('close', () => { dialog.remove(); resolve(answer); });
            document.body.appendChild(dialog);
            if (typeof dialog.showModal === 'function') dialog.showModal();
            else dialog.setAttribute('open', '');
            cancel.focus();
        });
    }

    async function confirmWithPasskey(username, texts) {
        const WA = window.WebAuthnUtils;
        if (!WA || !WA.isSupported() || !username) return false;
        const go = await confirmDialog(
            (texts && texts.prompt) || tr('stepUp.prompt', 'This change needs a fresh confirmation. Confirm with your passkey to continue.'),
            tr('stepUp.button', 'Confirm with passkey'),
            tr('stepUp.title', 'Confirm it is you')
        );
        if (!go) return false;
        const failed = tr('stepUp.failed', 'The passkey confirmation did not succeed. Try again.');
        const begin = await fetch('/auth/webauthn/authenticate/begin?username=' + encodeURIComponent(username), {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
        });
        if (!begin.ok) throw new Error(failed);
        const data = await begin.json();
        const publicKey = data.options || data;
        WA.prepareAuthenticationOptions(publicKey);
        const credential = await navigator.credentials.get({ publicKey });
        const done = await fetch('/auth/webauthn/authenticate/complete', {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(WA.processAuthenticationResponse(credential)),
        });
        const result = await done.json().catch(() => ({}));
        if (!done.ok || !result.success) throw new Error(failed);
        return true;
    }

    async function sendOnce(method, url, payload, signal) {
        const headers = { Accept: 'application/json' };
        const token = readCsrfToken();
        if (token) headers['X-CSRF-Token'] = token;
        const options = { method, credentials: 'same-origin', headers };
        if (signal) options.signal = signal;
        if (payload !== undefined) {
            headers['Content-Type'] = 'application/json';
            options.body = JSON.stringify(payload);
        }
        const resp = await fetch(url, options);
        let body = null;
        try { body = await resp.json(); } catch (e) { }
        if (!resp.ok) {
            const detail = body && body.detail;
            const err = new Error(
                (detail && (detail.message || (typeof detail === 'string' ? detail : ''))) || ('HTTP ' + resp.status)
            );
            err.status = resp.status;
            err.code = detail && detail.code;
            err.stepUp = !!(detail && detail.step_up_required);
            err.username = detail && detail.username;
            throw err;
        }
        return body;
    }

    let inFlight = null;

    async function send(method, url, payload, texts, signal) {
        try {
            return await sendOnce(method, url, payload, signal);
        } catch (err) {
            if (!err.stepUp) throw err;
            if (!inFlight) {
                inFlight = confirmWithPasskey(err.username, texts).finally(() => { inFlight = null; });
            }
            let confirmed = false;
            try {
                confirmed = await inFlight;
            } catch (e) {
                if (e && e.name === 'NotAllowedError') throw err;
                throw e;
            }
            if (!confirmed) throw err;
            return sendOnce(method, url, payload, signal);
        }
    }

    window.GadnetStepUp = { send, confirmDialog };
})();
