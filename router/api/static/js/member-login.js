'use strict';

(function () {
    const form = document.getElementById('login-form');
    const submit = document.getElementById('login-submit');
    const errorBox = document.getElementById('error-message');
    const okBox = document.getElementById('success-message');
    if (!form || !submit) return;

    const msg = {
        startFailed: form.dataset.msgStartFailed,
        notVerified: form.dataset.msgNotVerified,
        done: form.dataset.msgDone,
        cancelled: form.dataset.msgCancelled,
        network: form.dataset.msgNetwork,
        failed: form.dataset.msgNotVerified,
        byCode: {
            rate_limited: form.dataset.msgRateLimited,
            passkey_failed: form.dataset.msgNotVerified,
            options_failed: form.dataset.msgStartFailed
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
        for (const b of [errorBox, okBox]) {
            b.textContent = '';
            b.classList.remove('show');
        }
        if (box && text) {
            box.textContent = text;
            box.classList.add('show');
        }
    }

    if (!window.WebAuthnUtils || !window.WebAuthnUtils.isSupported()) {
        document.getElementById('login-unsupported').hidden = false;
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
        submit.disabled = true;
        const methodChoice = form.querySelector('.portal-passkey-method');
        if (methodChoice) methodChoice.disabled = true;
        show(null, '');
        try {
            const begin = await postJson('/auth/member-login/challenge');
            if (!begin.ok) {
                show(errorBox, refusal(begin, msg.startFailed));
                return;
            }
            const publicKey = begin.data.options || begin.data;
            window.WebAuthnUtils.prepareAuthenticationOptions(publicKey);
            window.WebAuthnUtils.selectAuthenticator(publicKey, form.querySelector('input[name="passkey-method"]:checked')?.value, false);
            const credential = await navigator.credentials.get({ publicKey });
            if (!credential) {
                show(errorBox, msg.notVerified);
                return;
            }
            const finish = await postJson('/auth/member-login/complete', {
                credential: window.WebAuthnUtils.processAuthenticationResponse(credential),
                redirect: form.dataset.redirect
            });
            if (!finish.ok || !finish.data.redirect) {
                show(errorBox, refusal(finish, msg.notVerified));
                return;
            }
            form.hidden = true;
            show(okBox, msg.done);
            const target = String(finish.data.redirect || '/member/');
            window.location.assign(target.startsWith('/member') ? target : '/member/');
        } catch (err) {
            show(errorBox, failureText(err));
        } finally {
            submit.disabled = false;
            if (methodChoice) methodChoice.disabled = false;
        }
    });
})();
