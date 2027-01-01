'use strict';

(function () {
    const form = document.getElementById('enrol-form');
    const submit = document.getElementById('enrol-submit');
    const errorBox = document.getElementById('error-message');
    const okBox = document.getElementById('success-message');
    const codeBox = document.getElementById('enrol-code-error') || errorBox;
    const codeNew = document.getElementById('enrol-code-new');
    const codeRepeat = document.getElementById('enrol-code-repeat');
    if (!form || !submit) return;

    const base = window.location.pathname.replace(/\/+$/, '');
    const msg = {
        startFailed: form.dataset.msgStartFailed,
        notCreated: form.dataset.msgNotCreated,
        saveFailed: form.dataset.msgSaveFailed,
        done: form.dataset.msgDone,
        defaultName: form.dataset.defaultName || 'Passkey',
        cancelled: form.dataset.msgCancelled,
        network: form.dataset.msgNetwork,
        failed: form.dataset.msgNotCreated,
        alreadyRegistered: form.dataset.msgAlreadyRegistered,
        doneCode: form.dataset.msgDoneCode,
        doneAdmin: form.dataset.msgDoneAdmin,
        byCode: {
            rate_limited: form.dataset.msgRateLimited,
            link_invalid: form.dataset.msgLinkInvalid,
            in_progress: form.dataset.msgInProgress,
            wrong_device: form.dataset.msgWrongDevice,
            profile_code_format: form.dataset.msgProfileCodeFormat,
            profile_code_mismatch: form.dataset.msgProfileCodeMismatch
        }
    };

    function refusal(result, fallback) {
        const code = result && result.data && result.data.error;
        return (code && msg.byCode[code]) || fallback;
    }

    function failureText(err) {
        return window.WebAuthnUtils.getErrorMessage(err, {
            cancelled: msg.cancelled,
            network: msg.network,
            failed: msg.failed,
            alreadyRegistered: msg.alreadyRegistered
        });
    }

    function show(box, text) {
        for (const b of [errorBox, okBox, codeBox]) {
            b.textContent = '';
            b.classList.remove('show');
        }
        if (box && text) {
            box.textContent = text;
            box.classList.add('show');
            box.scrollIntoView({ block: 'nearest' });
        }
    }

    function codeFields() {
        if (!codeNew || !codeRepeat) return {};
        if (!/^[0-9]{8,12}$/.test(codeNew.value)) {
            codeNew.focus();
            show(codeBox, msg.byCode.profile_code_format);
            return null;
        }
        if (codeNew.value !== codeRepeat.value) {
            codeRepeat.value = '';
            codeRepeat.focus();
            show(codeBox, msg.byCode.profile_code_mismatch);
            return null;
        }
        return { new_profile_code: codeNew.value, repeat_profile_code: codeRepeat.value };
    }

    if (!window.WebAuthnUtils || !window.WebAuthnUtils.isSupported()) {
        document.getElementById('enrol-unsupported').hidden = false;
        form.hidden = true;
        return;
    }

    async function postJson(url, body) {
        const response = await fetch(url, {
            method: 'POST',
            credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
            body: JSON.stringify(body || {})
        });
        let data = {};
        try { data = await response.json(); } catch (_) { }
        return { ok: response.ok, status: response.status, data };
    }

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        show(null, '');
        const codes = codeFields();
        if (!codes) return;
        submit.disabled = true;
        const methodChoice = form.querySelector('.portal-passkey-method');
        if (methodChoice) methodChoice.disabled = true;
        try {
            const begin = await postJson(`${base}/options`);
            if (!begin.ok) {
                show(errorBox, refusal(begin, msg.startFailed));
                if (begin.status === 410 || begin.status === 403) form.hidden = true;
                return;
            }
            const publicKey = window.WebAuthnUtils.prepareRegistrationOptions(begin.data.options);
            window.WebAuthnUtils.selectAuthenticator(publicKey, form.querySelector('input[name="passkey-method"]:checked')?.value, true);
            const credential = await navigator.credentials.create({ publicKey });
            if (!credential) {
                show(errorBox, msg.notCreated);
                return;
            }
            const name = (document.getElementById('enrol-name').value || '').trim() || msg.defaultName;
            const payload = window.WebAuthnUtils.processRegistrationResponse(credential, name);
            payload.credential_name = name;
            payload.device_name = name;
            Object.assign(payload, codes);
            const finish = await postJson(`${base}/complete`, payload);
            if (!finish.ok) {
                const code = finish.data && finish.data.error;
                if (code === 'profile_code_format' || code === 'profile_code_mismatch') {
                    show(codeBox, refusal(finish, msg.saveFailed));
                    return;
                }
                show(errorBox, refusal(finish, msg.saveFailed));
                if (finish.status === 410 || finish.status === 403) form.hidden = true;
                return;
            }
            form.hidden = true;
            if (codeNew) codeNew.value = codeRepeat.value = '';
            if (form.dataset.adminLink === 'true') {
                show(okBox, msg.doneAdmin || msg.done);
            } else {
                show(okBox, finish.data.profile_code_set && msg.doneCode ? msg.doneCode : msg.done);
            }
            const signIn = document.getElementById('enrol-signin');
            if (signIn) signIn.hidden = false;
        } catch (err) {
            show(errorBox, failureText(err));
        } finally {
            submit.disabled = false;
            if (methodChoice) methodChoice.disabled = false;
        }
    });
})();
