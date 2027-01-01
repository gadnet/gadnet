'use strict';
const button = document.getElementById('unlock');
const status = document.getElementById('status');
const codeField = document.getElementById('code-field');
const codeInput = document.getElementById('code');
const codeRequired = codeField.dataset.required === '1';
codeField.hidden = !codeRequired;
const decode = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const encode = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
button.onclick = async () => {
    if (codeRequired && !/^[0-9]{8,12}$/.test(codeInput.value)) { codeInput.focus(); return; }
    button.disabled = true;
    try {
        const path = location.pathname;
        const optionsResponse = await fetch(path + '/challenge', {method: 'POST'});
        if (!optionsResponse.ok) throw new Error('expired');
        const options = await optionsResponse.json();
        const publicKey = options.publicKey || options;
        publicKey.challenge = decode(publicKey.challenge);
        if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map(c => ({...c, id: decode(c.id)}));
        publicKey.userVerification = 'required';
        const c = await navigator.credentials.get({publicKey});
        const assertion = {
            id: c.id, rawId: encode(c.rawId), type: c.type,
            response: {authenticatorData: encode(c.response.authenticatorData), clientDataJSON: encode(c.response.clientDataJSON), signature: encode(c.response.signature), userHandle: c.response.userHandle ? encode(c.response.userHandle) : null}
        };
        const response = await fetch(path + '/complete', {method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify(codeRequired ? {assertion, profile_code: codeInput.value} : assertion)});
        codeInput.value = '';
        if (response.status === 403) {
            const detail = await response.json().then(j => String(j.detail || ''), () => '');
            if (detail.startsWith('profile_code')) throw new Error('code');
        }
        if (!response.ok) throw new Error('refused');
        status.textContent = button.dataset.verified;
    } catch (error) {
        status.textContent = error && error.message === 'code' ? button.dataset.codeFailed : button.dataset.failed;
        button.disabled = false;
    }
};
