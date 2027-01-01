'use strict';

(function () {
    const form = document.getElementById('pair-form');
    const submit = document.getElementById('pair-submit');
    const certForm = document.getElementById('pair-cert-form');
    const certSubmit = document.getElementById('pair-cert-submit');
    const pinInput = document.getElementById('pair-pin');
    const errorBox = document.getElementById('error-message');
    const okBox = document.getElementById('success-message');
    const confirmError = document.getElementById('pair-confirm-error') || errorBox;
    const openApp = document.getElementById('open-app');
    const openAppLink = document.getElementById('open-app-link');
    const confirmBox = document.getElementById('pair-confirm');
    const confirmText = document.getElementById('pair-confirm-text');
    const approveButton = document.getElementById('pair-approve');
    const cancelButton = document.getElementById('pair-cancel');
    const passkeySection = document.getElementById('pair-passkey');
    const certSection = document.getElementById('pair-cert');
    if (!form) return;

    const msg = {
        startFailed: form.dataset.msgStartFailed,
        notVerified: form.dataset.msgNotVerified,
        done: form.dataset.msgDone,
        openApp: form.dataset.msgOpenApp,
        cancelled: form.dataset.msgCancelled,
        network: form.dataset.msgNetwork,
        failed: form.dataset.msgNotVerified,
        pinFormat: form.dataset.msgPinFormat,
        pinAttempts: form.dataset.msgPinAttempts,
        confirmPair: form.dataset.msgConfirmPair,
        confirmUnlock: form.dataset.msgConfirmUnlock,
        pairCancelled: form.dataset.msgPairCancelled,
        profileCode: {
            profile_code_format: form.dataset.msgProfileCodeFormat,
            profile_code_mismatch: form.dataset.msgProfileCodeMismatch,
            profile_code_same: form.dataset.msgProfileCodeSame,
            profile_code_locked: form.dataset.msgProfileCodeLocked,
            profile_code_changed: form.dataset.msgProfileCodeChanged,
            profile_code_required: form.dataset.msgProfileCodeRequired,
            profile_code_invalid: form.dataset.msgProfileCodeInvalid,
            profile_code_change_required: form.dataset.msgProfileCodeChangeRequired
        },
        byCode: {
            rate_limited: form.dataset.msgRateLimited,
            passkey_failed: form.dataset.msgNotVerified,
            options_failed: form.dataset.msgStartFailed,
            bad_request: form.dataset.msgBadRequest,
            certificate_not_presented: form.dataset.msgCertNotPresented,
            pin_invalid: form.dataset.msgPinInvalid,
            pin_locked: form.dataset.msgPinLocked,
            certificate_rejected: form.dataset.msgCertRejected,
            approval_invalid: form.dataset.msgApprovalInvalid
        }
    };

    function refusal(result, fallback) {
        const data = result && result.data;
        const code = data && data.error;
        if (code === 'pin_invalid' && typeof data.attempts_remaining === 'number'
            && data.attempts_remaining > 0 && msg.pinAttempts) {
            return msg.pinAttempts.replace('{count}', String(data.attempts_remaining));
        }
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
        for (const b of [errorBox, okBox, confirmError]) {
            if (!b) continue;
            b.textContent = '';
            b.classList.remove('show');
        }
        if (box && text) {
            box.textContent = text;
            box.classList.add('show');
            box.scrollIntoView({ block: 'nearest' });
        }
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

    function returnToApp(redirect) {
        form.hidden = true;
        if (certForm) certForm.hidden = true;
        show(okBox, msg.done);
        openAppLink.href = redirect;
        openApp.hidden = false;
        window.location.assign(redirect);
        setTimeout(() => { show(okBox, msg.openApp); }, 2500);
    }

    function setSignInHidden(hidden) {
        if (passkeySection) passkeySection.hidden = hidden;
        if (certSection) certSection.hidden = hidden;
    }

    let pendingApproval = null;
    let pendingCodeSetup = false;
    let pendingCodeConfig = null;
    let useProfileCode = true;
    const codeChoice = document.getElementById('pair-code-choice');
    function updateCodeChoice() {
        const confirm = pendingCodeConfig;
        if (!confirm) return;
        useProfileCode = !confirm.mobile_passkey_only && (!confirm.mobile_code_choice ||
            codeChoice?.querySelector('input:checked')?.value !== 'passkey');
        const privateField = document.getElementById('pair-profile-code-field');
        if (privateField) privateField.hidden = !useProfileCode || !confirm.profile_code_current_required;
        pendingCodeSetup = useProfileCode && !!confirm.profile_code_setup;
        document.getElementById('pair-profile-code-new-fields').hidden = !pendingCodeSetup;
        const hint = document.getElementById('pair-profile-code-temp-hint');
        if (hint) hint.hidden = !(pendingCodeSetup && confirm.profile_code_current_required);
        clearCodes();
    }
    codeChoice?.addEventListener('change', updateCodeChoice);
    function askToConfirm(confirm) {
        pendingCodeConfig = confirm;
        if (codeChoice) {
            codeChoice.hidden = !confirm?.mobile_code_choice;
            const pin = codeChoice.querySelector('input[value="pin"]');
            if (pin) pin.checked = true;
        }
        const privateField = document.getElementById('pair-profile-code-field');
        if (privateField) privateField.hidden = !confirm?.profile_code_current_required;
        pendingCodeSetup = !!confirm?.profile_code_setup;
        document.getElementById('pair-profile-code-new-fields').hidden = !pendingCodeSetup;
        const tempHint = document.getElementById('pair-profile-code-temp-hint');
        if (tempHint) tempHint.hidden = !(pendingCodeSetup && confirm?.profile_code_current_required);
        clearCodes();
        updateCodeChoice();
        if (!confirm || !confirm.approval || !confirmBox) {
            show(errorBox, msg.byCode.approval_invalid);
            return;
        }
        pendingApproval = confirm.approval;
        const template = confirm.purpose === 'unlock' ? msg.confirmUnlock : msg.confirmPair;
        confirmText.textContent = template.replace('{username}', String(confirm.username || ''));
        show(null, '');
        setSignInHidden(true);
        confirmBox.hidden = false;
        approveButton.focus();
    }

    function clearCodes() {
        for (const id of ['pair-profile-code', 'pair-profile-code-new', 'pair-profile-code-repeat']) {
            const input = document.getElementById(id);
            if (input) input.value = '';
        }
    }

    function setConfirmBusy(busy) {
        approveButton.disabled = busy;
        cancelButton.disabled = busy;
        codeChoice?.querySelectorAll('input').forEach(input => { input.disabled = busy; });
    }

    if (approveButton && cancelButton) {
        approveButton.addEventListener('click', async () => {
            if (!pendingApproval) return;
            const privateField = document.getElementById('pair-profile-code-field');
            const privateCode = document.getElementById('pair-profile-code');
            const next = document.getElementById('pair-profile-code-new');
            const repeated = document.getElementById('pair-profile-code-repeat');
            const refuseLocally = (code, field) => {
                if (field) field.focus();
                show(confirmError, msg.profileCode[code] || form.dataset.msgProfileCode);
            };
            if (privateField && !privateField.hidden && privateCode && !privateCode.value) {
                refuseLocally('profile_code_required', privateCode);
                return;
            }
            if (pendingCodeSetup) {
                if (!/^[0-9]{8,12}$/.test(next.value)) {
                    refuseLocally('profile_code_format', next);
                    return;
                }
                if (next.value !== repeated.value) {
                    repeated.value = '';
                    refuseLocally('profile_code_mismatch', repeated);
                    return;
                }
            }
            setConfirmBusy(true);
            try {
                const result = await postJson('/browser/pair/approve', { approval: pendingApproval, use_profile_code: useProfileCode, profile_code: useProfileCode ? privateCode?.value || '' : '', ...(pendingCodeSetup ? {new_profile_code:next.value,repeat_profile_code:repeated.value} : {}) });
                if (!result.ok || !result.data.redirect) {
                    const codeError = String(result.data?.error || '');
                    if (codeError === 'profile_code_changed') {
                        clearCodes();
                        pendingApproval = null;
                        confirmBox.hidden = true;
                        setSignInHidden(false);
                        show(errorBox, msg.profileCode.profile_code_changed);
                        return;
                    }
                    if (codeError.startsWith('profile_code_')) {
                        if (!pendingCodeSetup) privateField.hidden = false;
                        let retry = null;
                        if (codeError === 'profile_code_required' || codeError === 'profile_code_invalid') {
                            privateCode.value = '';
                            retry = privateCode;
                        } else if (pendingCodeSetup && codeError !== 'profile_code_locked') {
                            next.value = repeated.value = '';
                            retry = next;
                        }
                        if (retry) retry.focus();
                        show(confirmError, msg.profileCode[codeError] || form.dataset.msgProfileCode);
                        return;
                    }
                    clearCodes();
                    pendingApproval = null;
                    confirmBox.hidden = true;
                    show(errorBox, refusal(result, msg.byCode.approval_invalid));
                    return;
                }
                clearCodes();
                pendingApproval = null;
                confirmBox.hidden = true;
                returnToApp(result.data.redirect);
            } catch (_err) {
                show(errorBox, msg.network);
            } finally {
                setConfirmBusy(false);
            }
        });
        cancelButton.addEventListener('click', async () => {
            clearCodes();
            const approval = pendingApproval;
            pendingApproval = null;
            confirmBox.hidden = true;
            show(okBox, msg.pairCancelled);
            if (!approval) return;
            try {
                await postJson('/browser/pair/cancel', { approval });
            } catch (_err) { }
        });
    }

    function pairingRequest() {
        return {
            redirect_uri: form.dataset.redirectUri,
            code_challenge: form.dataset.codeChallenge,
            device_label: form.dataset.deviceLabel,
            device_platform: form.dataset.devicePlatform,
            mobile_passkey_only: form.dataset.mobilePasskeyOnly === 'true'
        };
    }

    if (certForm && certSubmit && pinInput) {
        certForm.addEventListener('submit', async (event) => {
            event.preventDefault();
            const pin = (pinInput.value || '').trim();
            if (!/^[0-9]{4,12}$/.test(pin)) {
                show(errorBox, msg.pinFormat);
                pinInput.focus();
                return;
            }
            certSubmit.disabled = true;
            show(null, '');
            try {
                const body = pairingRequest();
                body.pin = pin;
                const result = await postJson('/browser/pair/cert-pin', body);
                if (!result.ok || !result.data.confirm) {
                    show(errorBox, refusal(result, msg.byCode.pin_invalid));
                    pinInput.value = '';
                    return;
                }
                pinInput.value = '';
                askToConfirm(result.data.confirm);
            } catch (_err) {
                show(errorBox, msg.network);
            } finally {
                certSubmit.disabled = false;
            }
        });
    }

    if (!submit || !window.WebAuthnUtils || !window.WebAuthnUtils.isSupported()) {
        document.getElementById('pair-unsupported').hidden = false;
        form.hidden = true;
        return;
    }

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        submit.disabled = true;
        show(null, '');
        try {
            const begin = await postJson('/browser/pair/challenge');
            if (!begin.ok) {
                show(errorBox, refusal(begin, msg.startFailed));
                return;
            }
            const publicKey = begin.data.options || begin.data;
            window.WebAuthnUtils.prepareAuthenticationOptions(publicKey);
            const credential = await navigator.credentials.get({ publicKey });
            if (!credential) {
                show(errorBox, msg.notVerified);
                return;
            }
            const body = pairingRequest();
            body.credential = window.WebAuthnUtils.processAuthenticationResponse(credential);
            const finish = await postJson('/browser/pair/complete', body);
            if (!finish.ok || !finish.data.confirm) {
                show(errorBox, refusal(finish, msg.notVerified));
                return;
            }
            askToConfirm(finish.data.confirm);
        } catch (err) {
            show(errorBox, failureText(err));
        } finally {
            submit.disabled = false;
        }
    });
})();
